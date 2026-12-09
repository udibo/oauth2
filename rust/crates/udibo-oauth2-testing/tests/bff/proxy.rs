//! `describe("HonoBff.proxy")` from `proxy.test.ts`. [`Proxied`] mounts the
//! axum adapter's proxy handler in front of an upstream stub.
//!
//! "forwards the request body as a stream", "streams the response body
//! back without buffering it" and the redirect mode half of "does not
//! follow upstream redirects" are in `udibo-oauth2-axum/tests/bff_proxy.rs`,
//! which needs a real body stream and HTTP client.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_util::future::{BoxFuture, join_all};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::{Value, json};
use udibo_oauth2::bff::{
    BackchannelLogoutStore, Bff, BffProxy, CsrfOptions, DEFAULT_PROXY_FORWARD_HEADERS,
    EncryptedCookieSessionStore, LogoutCriteria, MemorySessionStore, ProxyOptions, SessionData,
    SessionStore,
};
use udibo_oauth2::client::{
    AuthorizationServerEndpoints, DirectClient, DirectClientOptions, TokenBundle,
};
use udibo_oauth2::services::async_trait;
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};
use udibo_oauth2::{Request, Response};
use udibo_oauth2_axum::bff::{BffRoutes, BoxError};

use crate::{
    AUTHORIZE_URL, CLIENT_ID, CLIENT_SECRET, REDIRECT_URI, REVOKE_URL, Req, SESSION, Setup,
    TOKEN_URL, fixture, header, json, run, set_cookies,
};

const UPSTREAM: &str = "https://api.example.test/v1";

/// One request the upstream received.
#[derive(Clone, Debug)]
struct Call {
    method: Method,
    url: String,
    headers: HeaderMap,
    body: Bytes,
}

impl Call {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }
}

/// An upstream answer: `None` for a body-less response, `Err` for one
/// that never arrives.
type Answer = Result<http::Response<Option<Bytes>>, ()>;

type Respond = Arc<dyn Fn(usize, &Call) -> Answer + Send + Sync>;

/// Records every proxied call and answers with `respond(attempt, call)`.
#[derive(Clone)]
struct Upstream {
    calls: Arc<Mutex<Vec<Call>>>,
    respond: Respond,
}

impl Upstream {
    fn new(respond: impl Fn(usize, &Call) -> Answer + Send + Sync + 'static) -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            respond: Arc::new(respond),
        }
    }

    fn ok() -> Self {
        Self::new(|_, _| Ok(answer(StatusCode::OK, &[], Some("[]"))))
    }

    fn calls(&self) -> Vec<Call> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn send(&self, request: http::Request<Bytes>) -> Answer {
        let (parts, body) = request.into_parts();
        let call = Call {
            method: parts.method,
            url: parts.uri.to_string(),
            headers: parts.headers,
            body,
        };
        let attempt = {
            let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
            calls.push(call.clone());
            calls.len()
        };
        (self.respond)(attempt, &call)
    }
}

fn answer(
    status: StatusCode,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> http::Response<Option<Bytes>> {
    let mut response = http::Response::new(body.map(|body| Bytes::from(body.to_owned())));
    *response.status_mut() = status;
    for (name, value) in headers {
        response.headers_mut().append(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    response
}

fn invalid_token_challenge() -> Answer {
    Ok(answer(
        StatusCode::UNAUTHORIZED,
        &[("www-authenticate", "Bearer error=\"invalid_token\"")],
        None,
    ))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IdpMode {
    Issues,
    Fails,
    Transport,
    Server,
}

type IdpHook = Arc<dyn Fn() -> BoxFuture<'static, ()> + Send + Sync>;

/// The authorization server's token endpoint: issues `access-N` and
/// `refresh-N`, refuses `invalid_grant`, or never answers.
struct Idp {
    mode: IdpMode,
    issued: AtomicUsize,
    refresh_tokens_seen: Mutex<Vec<String>>,
    before_answer: Option<IdpHook>,
}

impl Idp {
    fn new(mode: IdpMode) -> Arc<Self> {
        Arc::new(Self {
            mode,
            issued: AtomicUsize::new(1),
            refresh_tokens_seen: Mutex::new(Vec::new()),
            before_answer: None,
        })
    }

    fn seen(&self) -> Vec<String> {
        self.refresh_tokens_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl HttpClient for Idp {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        _limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let refresh_token = url::form_urlencoded::parse(request.body())
            .find(|(key, _)| key == "refresh_token")
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default();
        self.refresh_tokens_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(refresh_token);
        if let Some(hook) = &self.before_answer {
            hook().await;
        }
        let json_response = |status: StatusCode, body: Value| {
            let mut response = http::Response::new(Bytes::from(body.to_string()));
            *response.status_mut() = status;
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            response
        };
        match self.mode {
            IdpMode::Transport => Err(HttpError::Transport(Box::new(std::io::Error::other(
                "connection reset",
            )))),
            IdpMode::Server => {
                let mut response =
                    http::Response::new(Bytes::from_static(b"upstream is having a moment"));
                *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                Ok(response)
            }
            IdpMode::Fails => Ok(json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_grant"}),
            )),
            IdpMode::Issues => {
                let issued = self.issued.fetch_add(1, Ordering::SeqCst) + 1;
                Ok(json_response(
                    StatusCode::OK,
                    json!({
                        "access_token": format!("access-{issued}"),
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "refresh_token": format!("refresh-{issued}"),
                    }),
                ))
            }
        }
    }
}

fn idp_client(idp: Arc<Idp>) -> Arc<DirectClient> {
    Arc::new(
        DirectClient::new(
            DirectClientOptions::new(CLIENT_ID, idp)
                .with_client_secret(CLIENT_SECRET)
                .with_redirect_uri(REDIRECT_URI)
                .with_allow_insecure_endpoints(true)
                .with_expected_issuer(crate::ISSUER)
                .with_endpoints(
                    AuthorizationServerEndpoints::new()
                        .with_jwks(crate::JWKS_URL)
                        .with_authorization(AUTHORIZE_URL)
                        .with_token(TOKEN_URL)
                        .with_revocation(REVOKE_URL),
                ),
        )
        .unwrap(),
    )
}

/// The TypeScript `makeBff`: CSRF on, insecure cookies, over `store`.
fn make_bff(idp: &Arc<Idp>, store: Arc<dyn SessionStore>, csrf: Option<CsrfOptions>) -> Bff {
    let builder = fixture().setup(Setup {
        client: Some(idp_client(Arc::clone(idp))),
        store: Some(store),
        csrf: true,
        ..Setup::default()
    });
    match csrf {
        Some(csrf) => builder.csrf(csrf),
        None => builder,
    }
    .build()
    .unwrap()
}

/// The adapter stand-in.
struct Proxied {
    proxy: BffProxy,
    router: axum::Router,
}

impl Proxied {
    fn new(bff: &Bff, target: &str, options: ProxyOptions, upstream: &Upstream) -> Self {
        Self::mounted(bff, target, options, upstream, |handler| {
            axum::Router::new().fallback_service(handler)
        })
    }

    /// The proxy handler mounted into a router by `mount`.
    fn mounted(
        bff: &Bff,
        target: &str,
        options: ProxyOptions,
        upstream: &Upstream,
        mount: impl FnOnce(axum::routing::MethodRouter) -> axum::Router,
    ) -> Self {
        let upstream = upstream.clone();
        let client = move |request: http::Request<axum::body::Body>| {
            let upstream = upstream.clone();
            async move {
                use http_body_util::BodyExt as _;
                let (parts, body) = request.into_parts();
                let body = body.collect().await?.to_bytes();
                match upstream.send(http::Request::from_parts(parts, body)) {
                    Ok(answer) => Ok(answer.map(|body| match body {
                        Some(body) => axum::body::Body::from(body),
                        None => axum::body::Body::empty(),
                    })),
                    Err(()) => Err(BoxError::from("unreachable")),
                }
            }
        };
        let routes = BffRoutes::new(bff.clone()).on_error(|error| panic!("proxy failed: {error}"));
        let handler = routes
            .proxy(target, options.clone(), Arc::new(client))
            .unwrap();
        Self {
            proxy: bff.proxy(target, options).unwrap(),
            router: mount(handler),
        }
    }

    fn api(bff: &Bff, upstream: &Upstream) -> Self {
        Self::new(
            bff,
            UPSTREAM,
            ProxyOptions::new().strip_prefix("/api"),
            upstream,
        )
    }

    fn send(&self, request: Req) -> Response {
        run(self.handle(request.build()))
    }

    async fn handle(&self, request: Request) -> Response {
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;
        let response = self
            .router
            .clone()
            .oneshot(request.map(axum::body::Body::from))
            .await
            .unwrap_or_else(|never| match never {});
        let (parts, body) = response.into_parts();
        Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
    }
}

fn session_data(expires_in: Duration) -> SessionData {
    let mut tokens = TokenBundle::new("access-1");
    tokens.access_token_expires_at = Some(SystemTime::now() + expires_in);
    let mut data = SessionData::new(tokens, SystemTime::now());
    data.refresh_token = Some("refresh-1".to_owned().into());
    data
}

fn seed(store: &dyn SessionStore) -> String {
    run(store.create(session_data(Duration::from_secs(3600)))).unwrap()
}

fn seed_expiring(store: &dyn SessionStore) -> String {
    run(store.create(session_data(Duration::from_secs(5)))).unwrap()
}

fn get(path: &str, value: &str) -> Req {
    Req::get(path)
        .cookie(&format!("{SESSION}={value}"))
        .header("x-csrf", "1")
}

fn access_token_of(store: &dyn SessionStore, value: &str) -> Option<String> {
    run(store.read(value))
        .unwrap()
        .map(|data| data.tokens.access_token.expose_secret().to_owned())
}

struct Harness {
    idp: Arc<Idp>,
    store: Arc<MemorySessionStore>,
    bff: Bff,
}

fn setup(mode: IdpMode) -> Harness {
    let idp = Idp::new(mode);
    let store = Arc::new(MemorySessionStore::new());
    let bff = make_bff(&idp, store.clone(), None);
    Harness { idp, store, bff }
}

fn first_url(upstream: &Upstream) -> String {
    upstream.calls()[0].url.clone()
}

// request passthrough

#[test]
fn maps_method_path_and_query_onto_the_configured_target() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(
        Req::new(Method::DELETE, "/api/things?page=2&q=a%20b")
            .cookie(&format!("{SESSION}={}", seed(s.store.as_ref())))
            .header("x-csrf", "1"),
    );

    assert_eq!(response.status(), StatusCode::OK);
    let calls = upstream.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].url,
        "https://api.example.test/v1/things?page=2&q=a%20b"
    );
    assert_eq!(calls[0].method, Method::DELETE);
}

#[test]
fn appends_the_whole_request_path_when_no_prefix_is_stripped() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::new(&s.bff, UPSTREAM, ProxyOptions::new(), &upstream);

    proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(
        first_url(&upstream),
        "https://api.example.test/v1/api/things"
    );
}

#[test]
fn normalizes_a_target_with_a_trailing_slash() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::new(
        &s.bff,
        &format!("{UPSTREAM}/"),
        ProxyOptions::new().strip_prefix("/api"),
        &upstream,
    );

    proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(first_url(&upstream), "https://api.example.test/v1/things");
}

#[test]
fn maps_a_bare_mount_prefix_onto_the_target_root() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    proxied.send(get("/api", &seed(s.store.as_ref())));

    assert_eq!(first_url(&upstream), "https://api.example.test/v1/");
}

#[test]
fn forwards_the_request_body() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::new(|_, _| Ok(answer(StatusCode::CREATED, &[], Some("created"))));
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(
        get("/api/things", &seed(s.store.as_ref()))
            .method(Method::POST)
            .header("content-type", "application/json")
            .body(r#"{"name":"widget"}"#),
    );

    assert_eq!(response.status(), StatusCode::CREATED);
    let forwarded: Value = serde_json::from_slice(&upstream.calls()[0].body).unwrap();
    assert_eq!(forwarded, json!({"name": "widget"}));
}

#[test]
fn refuses_dot_segments_before_they_reach_the_target() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);
    let value = seed(s.store.as_ref());

    for path in [
        "/api/things/%2e%2e/secret",
        "/api/../admin",
        "/api/./things",
    ] {
        let response = proxied.send(get(path, &value));
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
    }
    assert!(upstream.calls().is_empty());
}

#[test]
fn merges_the_targets_own_query_which_wins_over_an_inbound_parameter() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::new(
        &s.bff,
        &format!("{UPSTREAM}?tenant=acme"),
        ProxyOptions::new().strip_prefix("/api"),
        &upstream,
    );
    let value = seed(s.store.as_ref());

    proxied.send(get("/api/things?page=2", &value));
    assert_eq!(
        first_url(&upstream),
        "https://api.example.test/v1/things?page=2&tenant=acme"
    );

    proxied.send(get("/api/things?tenant=evil", &value));
    let url = url::Url::parse(&upstream.calls()[1].url).unwrap();
    let tenants: Vec<String> = url
        .query_pairs()
        .filter(|(key, _)| key == "tenant")
        .map(|(_, value)| value.into_owned())
        .collect();
    assert_eq!(tenants, ["acme"]);
}

#[test]
fn forwards_an_encoded_separator_inside_a_resource_id() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get("/api/files/a%2Fb", &seed(s.store.as_ref())));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        first_url(&upstream),
        "https://api.example.test/v1/files/a%2Fb"
    );
}

#[test]
fn forwards_an_encoded_separator_in_a_repo_style_id() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get("/api/repos/octo%2Fcat", &seed(s.store.as_ref())));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        first_url(&upstream),
        "https://api.example.test/v1/repos/octo%2Fcat"
    );
}

#[test]
fn rejects_a_segment_whose_percent_escape_is_malformed() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get(
        "/api/things/%C0%AF%C0%AE%C0%AE",
        &seed(s.store.as_ref()),
    ));

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(&response)["error"], "invalid_request");
    assert!(upstream.calls().is_empty());
}

#[test]
fn rejects_a_segment_that_hides_a_separator_from_the_url_parser() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get("/api/%2e%2e%2f%2e%2e%2fadmin", &seed(s.store.as_ref())));

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(&response)["error"], "invalid_request");
    assert!(upstream.calls().is_empty());
}

// request header hygiene

#[test]
fn attaches_the_sessions_access_token() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(
        upstream.calls()[0].header("authorization"),
        Some("Bearer access-1")
    );
}

#[test]
fn never_forwards_the_session_cookie_the_csrf_header_or_an_inbound_authorization() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    proxied.send(
        get("/api/things", &seed(s.store.as_ref()))
            .header("authorization", "Bearer attacker-supplied"),
    );

    let call = &upstream.calls()[0];
    assert_eq!(call.header("cookie"), None);
    assert_eq!(call.header("x-csrf"), None);
    assert_eq!(call.header("authorization"), Some("Bearer access-1"));
}

#[test]
fn strips_hop_by_hop_headers_and_forwards_the_allowlisted_ones() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    proxied.send(
        get("/api/things", &seed(s.store.as_ref()))
            .header("accept", "application/json")
            .header("accept-language", "en-US")
            .header("if-none-match", "\"abc\"")
            .header("te", "trailers")
            .header("proxy-authorization", "Basic abc")
            .header("x-internal-note", "secret"),
    );

    let call = &upstream.calls()[0];
    assert_eq!(call.header("accept"), Some("application/json"));
    assert_eq!(call.header("accept-language"), Some("en-US"));
    assert_eq!(call.header("if-none-match"), Some("\"abc\""));
    assert_eq!(call.header("te"), None);
    assert_eq!(call.header("proxy-authorization"), None);
    assert_eq!(call.header("x-internal-note"), None);
}

#[test]
fn forwards_extra_headers_named_in_forward_headers_but_never_the_denied_ones() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let mut names: Vec<&str> = DEFAULT_PROXY_FORWARD_HEADERS.to_vec();
    names.extend(["x-tenant", "cookie", "x-csrf"]);
    let proxied = Proxied::new(
        &s.bff,
        UPSTREAM,
        ProxyOptions::new()
            .strip_prefix("/api")
            .forward_headers(names),
        &upstream,
    );

    proxied.send(get("/api/things", &seed(s.store.as_ref())).header("x-tenant", "acme"));

    let call = &upstream.calls()[0];
    assert_eq!(call.header("x-tenant"), Some("acme"));
    assert_eq!(call.header("cookie"), None);
    assert_eq!(call.header("x-csrf"), None);
}

#[test]
fn delivers_an_upstream_redirect_instead_of_following_it() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::new(|_, _| {
        Ok(answer(
            StatusCode::FOUND,
            &[("location", "https://elsewhere.test/")],
            None,
        ))
    });
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        header(&response, http::header::LOCATION).as_deref(),
        Some("https://elsewhere.test/")
    );
    assert_eq!(upstream.calls().len(), 1);
}

// response header hygiene

fn delivered(headers: &[(&str, &str)], body: Option<&str>) -> (Upstream, Response) {
    let s = setup(IdpMode::Issues);
    let owned: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    let body = body.map(str::to_owned);
    let upstream = Upstream::new(move |_, _| {
        let pairs: Vec<(&str, &str)> = owned
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        Ok(answer(StatusCode::OK, &pairs, body.as_deref()))
    });
    let proxied = Proxied::api(&s.bff, &upstream);
    let response = proxied.send(get("/api/things", &seed(s.store.as_ref())));
    (upstream, response)
}

fn response_header(response: &Response, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .map(|value| value.to_str().unwrap().to_owned())
}

#[test]
fn passes_upstream_headers_through_but_drops_set_cookie_hop_by_hop_and_content_coding() {
    let (_, response) = delivered(
        &[
            ("content-type", "application/json"),
            ("x-total-count", "17"),
            ("set-cookie", "upstream=1; Path=/"),
            ("connection", "keep-alive"),
            ("transfer-encoding", "chunked"),
            ("content-encoding", "gzip"),
            ("content-length", "4"),
        ],
        Some(r#"{"ok":true}"#),
    );

    assert_eq!(
        response_header(&response, "content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(
        response_header(&response, "x-total-count").as_deref(),
        Some("17")
    );
    assert!(set_cookies(&response).is_empty());
    assert_eq!(response_header(&response, "connection"), None);
    assert_eq!(response_header(&response, "transfer-encoding"), None);
    assert_eq!(response_header(&response, "content-encoding"), None);
    // The upstream's length is of the coded body; axum sets the length of
    // the body it delivers when that is known.
    assert!(matches!(
        response_header(&response, "content-length").as_deref(),
        None | Some("11")
    ));
    assert_eq!(crate::body_text(&response), r#"{"ok":true}"#);
}

#[test]
fn drops_headers_the_upstream_connection_field_names() {
    let (_, response) = delivered(
        &[
            ("connection", "x-internal-hop, close"),
            ("x-internal-hop", "leaked"),
            ("x-kept", "yes"),
        ],
        Some("[]"),
    );

    assert_eq!(response_header(&response, "x-internal-hop"), None);
    assert_eq!(response_header(&response, "connection"), None);
    assert_eq!(response_header(&response, "x-kept").as_deref(), Some("yes"));
}

#[test]
fn rewrites_an_upstream_location_into_the_mounts_namespace() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::new(|attempt, _| {
        let location = if attempt == 1 {
            "https://api.example.test/v1/things/42"
        } else {
            "/v1/things/43"
        };
        Ok(answer(
            StatusCode::CREATED,
            &[
                ("location", location),
                (
                    "content-location",
                    "https://api.example.test/v1/things/42?full=1",
                ),
            ],
            None,
        ))
    });
    let proxied = Proxied::api(&s.bff, &upstream);
    let value = seed(s.store.as_ref());

    let absolute = proxied.send(get("/api/things", &value).method(Method::POST));
    assert_eq!(
        response_header(&absolute, "location").as_deref(),
        Some("/api/things/42")
    );
    assert_eq!(
        response_header(&absolute, "content-location").as_deref(),
        Some("/api/things/42?full=1")
    );

    let relative = proxied.send(get("/api/things", &value).method(Method::POST));
    assert_eq!(
        response_header(&relative, "location").as_deref(),
        Some("/api/things/43")
    );
}

#[test]
fn leaves_a_genuinely_external_location_alone() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::new(|_, _| {
        Ok(answer(
            StatusCode::FOUND,
            &[("location", "https://cdn.example.com/blob/1")],
            None,
        ))
    });
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(
        response_header(&response, "location").as_deref(),
        Some("https://cdn.example.com/blob/1")
    );
}

#[test]
fn marks_the_response_private_cookie_varying_and_nosniff() {
    let (_, response) = delivered(
        &[
            ("cache-control", "public, max-age=60"),
            ("vary", "Accept-Encoding"),
        ],
        Some("[]"),
    );

    assert_eq!(
        response_header(&response, "cache-control").as_deref(),
        Some("private, public, max-age=60")
    );
    assert_eq!(
        response_header(&response, "vary").as_deref(),
        Some("Accept-Encoding, Cookie")
    );
    assert_eq!(
        response_header(&response, "x-content-type-options").as_deref(),
        Some("nosniff")
    );
}

#[test]
fn does_not_double_up_an_upstream_that_is_already_private() {
    let (_, response) = delivered(&[("cache-control", "no-store")], Some("[]"));

    assert_eq!(
        response_header(&response, "cache-control").as_deref(),
        Some("no-store")
    );
    assert_eq!(
        response_header(&response, "vary").as_deref(),
        Some("Cookie")
    );
}

#[test]
fn keeps_content_length_on_a_body_less_response() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::new(|_, _| {
        Ok(answer(
            StatusCode::OK,
            &[("content-length", "42"), ("content-type", "text/plain")],
            None,
        ))
    });
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get("/api/things", &seed(s.store.as_ref())).method(Method::HEAD));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response_header(&response, "content-length").as_deref(),
        Some("42")
    );
    assert_eq!(
        response_header(&response, "content-type").as_deref(),
        Some("text/plain")
    );
}

#[test]
fn passes_an_upstream_5xx_problem_details_body_through_verbatim() {
    let problem = json!({
        "type": "https://api.example.test/errors/overloaded",
        "title": "Service Unavailable",
        "status": 503,
    });
    let s = setup(IdpMode::Issues);
    let body = problem.to_string();
    let upstream = Upstream::new(move |_, _| {
        Ok(answer(
            StatusCode::SERVICE_UNAVAILABLE,
            &[
                ("content-type", "application/problem+json"),
                ("retry-after", "30"),
            ],
            Some(&body),
        ))
    });
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        response_header(&response, "content-type").as_deref(),
        Some("application/problem+json")
    );
    assert_eq!(
        response_header(&response, "retry-after").as_deref(),
        Some("30")
    );
    assert_eq!(json(&response), problem);
}

#[test]
fn answers_502_when_the_upstream_cannot_be_reached() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::new(|_, _| Err(()));
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(json(&response)["error"], "temporarily_unavailable");
}

// session and refresh

#[test]
fn answers_401_without_calling_upstream_when_there_is_no_session() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(Req::get("/api/things").header("x-csrf", "1"));

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_header(&response, "www-authenticate").as_deref(),
        Some("Bearer error=\"invalid_token\"")
    );
    assert_eq!(json(&response)["error"], "invalid_token");
    assert!(upstream.calls().is_empty());
}

#[test]
fn refreshes_proactively_when_the_access_token_is_near_expiry() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);
    let value = seed_expiring(s.store.as_ref());

    proxied.send(get("/api/things", &value));

    assert_eq!(s.idp.seen(), ["refresh-1"]);
    assert_eq!(
        upstream.calls()[0].header("authorization"),
        Some("Bearer access-2")
    );
}

#[test]
fn answers_502_temporarily_unavailable_when_a_proactive_refresh_cannot_reach_the_idp() {
    for mode in [IdpMode::Transport, IdpMode::Server] {
        let s = setup(mode);
        let upstream = Upstream::ok();
        let proxied = Proxied::api(&s.bff, &upstream);
        let value = seed_expiring(s.store.as_ref());

        let response = proxied.send(get("/api/things", &value));

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(json(&response)["error"], "temporarily_unavailable");
        assert!(upstream.calls().is_empty());
        assert_eq!(
            access_token_of(s.store.as_ref(), &value).as_deref(),
            Some("access-1"),
            "a refresh the IdP never answered must leave the session signed in"
        );
        assert!(set_cookies(&response).is_empty());
    }
}

#[test]
fn answers_401_and_clears_the_session_when_a_proactive_refresh_is_rejected() {
    let s = setup(IdpMode::Fails);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);
    let value = seed_expiring(s.store.as_ref());

    let response = proxied.send(get("/api/things", &value));

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json(&response)["error"], "invalid_token");
    assert!(upstream.calls().is_empty());
    assert!(run(s.store.read(&value)).unwrap().is_none());
}

#[test]
fn retries_once_with_a_refreshed_token_after_an_invalid_token_401() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::new(|attempt, _| {
        if attempt == 1 {
            Ok(answer(
                StatusCode::UNAUTHORIZED,
                &[
                    ("www-authenticate", "Bearer error=\"invalid_token\""),
                    ("content-type", "application/json"),
                ],
                Some(r#"{"error":"invalid_token"}"#),
            ))
        } else {
            Ok(answer(
                StatusCode::OK,
                &[("content-type", "application/json")],
                Some(r#"{"ok":true}"#),
            ))
        }
    });
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json(&response), json!({"ok": true}));
    let calls = upstream.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].header("authorization"), Some("Bearer access-1"));
    assert_eq!(calls[1].header("authorization"), Some("Bearer access-2"));
    assert!(calls[1].body.is_empty());
    assert_eq!(s.idp.seen(), ["refresh-1"]);
}

#[test]
fn retries_at_most_once() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::new(|_, _| invalid_token_challenge());
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(upstream.calls().len(), 2);
    assert_eq!(s.idp.seen().len(), 1);
}

#[test]
fn clears_the_session_and_answers_401_when_the_refresh_fails() {
    let s = setup(IdpMode::Fails);
    let upstream = Upstream::new(|_, _| invalid_token_challenge());
    let proxied = Proxied::api(&s.bff, &upstream);
    let value = seed(s.store.as_ref());

    let response = proxied.send(get("/api/things", &value));

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_header(&response, "www-authenticate").as_deref(),
        Some("Bearer error=\"invalid_token\"")
    );
    assert_eq!(json(&response)["error"], "invalid_token");
    assert_eq!(upstream.calls().len(), 1);
    assert!(run(s.store.read(&value)).unwrap().is_none());
    assert!(
        set_cookies(&response)
            .iter()
            .any(|cookie| cookie.starts_with(&format!("{SESSION}=")))
    );
}

#[test]
fn shares_one_refresh_across_concurrent_requests_instead_of_racing_the_token() {
    let s = setup(IdpMode::Issues);
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let recorded = Arc::clone(&seen);
    let upstream = Upstream::new(move |_, call| {
        let token = call.header("authorization").unwrap_or("").to_owned();
        if token == "Bearer access-1" {
            return invalid_token_challenge();
        }
        let mut seen = recorded.lock().unwrap_or_else(PoisonError::into_inner);
        if !seen.contains(&token) {
            seen.push(token);
        }
        Ok(answer(
            StatusCode::OK,
            &[("content-type", "application/json")],
            Some(r#"{"ok":true}"#),
        ))
    });
    let proxied = Proxied::api(&s.bff, &upstream);
    let value = seed(s.store.as_ref());

    let responses =
        run(join_all((0..3).map(|_| {
            proxied.handle(get("/api/things", &value).build())
        })));

    for response in &responses {
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json(response), json!({"ok": true}));
    }
    assert_eq!(s.idp.seen(), ["refresh-1"]);
    assert_eq!(
        *seen.lock().unwrap_or_else(PoisonError::into_inner),
        ["Bearer access-2"]
    );
    assert_eq!(
        access_token_of(s.store.as_ref(), &value).as_deref(),
        Some("access-2")
    );
}

#[test]
fn keeps_the_session_alive_when_the_idp_cannot_answer_the_refresh() {
    for mode in [IdpMode::Transport, IdpMode::Server] {
        let s = setup(mode);
        let upstream = Upstream::new(|_, _| invalid_token_challenge());
        let proxied = Proxied::api(&s.bff, &upstream);
        let value = seed(s.store.as_ref());

        let response = proxied.send(get("/api/things", &value));

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(json(&response)["error"], "temporarily_unavailable");
        assert_eq!(
            access_token_of(s.store.as_ref(), &value).as_deref(),
            Some("access-1")
        );
        assert!(set_cookies(&response).is_empty());
    }
}

#[test]
fn adopts_the_current_session_when_another_request_rotated_the_token_mid_exchange() {
    let store = Arc::new(MemorySessionStore::new());
    let value = seed(store.as_ref());
    let rotating = Arc::clone(&store);
    let rotated_value = value.clone();
    let idp = Arc::new(Idp {
        mode: IdpMode::Fails,
        issued: AtomicUsize::new(1),
        refresh_tokens_seen: Mutex::new(Vec::new()),
        before_answer: Some(Arc::new(move || {
            let store = Arc::clone(&rotating);
            let value = rotated_value.clone();
            Box::pin(async move {
                let mut live = store.read(&value).await.unwrap().unwrap();
                live.tokens.access_token = "access-9".to_owned().into();
                live.refresh_token = Some("refresh-9".to_owned().into());
                store.update(&value, live).await.unwrap();
            })
        })),
    });
    let bff = make_bff(&idp, store.clone(), None);
    let upstream = Upstream::new(|attempt, _| {
        if attempt == 1 {
            invalid_token_challenge()
        } else {
            Ok(answer(
                StatusCode::OK,
                &[("content-type", "application/json")],
                Some(r#"{"ok":true}"#),
            ))
        }
    });
    let proxied = Proxied::api(&bff, &upstream);

    let response = proxied.send(get("/api/things", &value));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        upstream.calls()[1].header("authorization"),
        Some("Bearer access-9")
    );
    let refresh = run(store.read(&value))
        .unwrap()
        .unwrap()
        .refresh_token
        .map(|token| token.expose_secret().to_owned());
    assert_eq!(refresh.as_deref(), Some("refresh-9"));
}

#[test]
fn passes_a_401_that_is_not_an_invalid_token_challenge_straight_through() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::new(|_, _| {
        Ok(answer(
            StatusCode::UNAUTHORIZED,
            &[("content-type", "application/json")],
            Some(r#"{"error":"nope"}"#),
        ))
    });
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(json(&response), json!({"error": "nope"}));
    assert_eq!(upstream.calls().len(), 1);
    assert!(s.idp.seen().is_empty());
}

#[test]
fn does_not_retry_a_request_that_carried_a_body() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::new(|_, _| invalid_token_challenge());
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(
        get("/api/things", &seed(s.store.as_ref()))
            .method(Method::POST)
            .header("content-type", "application/json")
            .body("{}"),
    );

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(upstream.calls().len(), 1);
    assert!(s.idp.seen().is_empty());
}

#[test]
fn skips_the_retry_when_retry_on_401_is_false() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::new(|_, _| invalid_token_challenge());
    let proxied = Proxied::new(
        &s.bff,
        UPSTREAM,
        ProxyOptions::new().strip_prefix("/api").retry_on_401(false),
        &upstream,
    );

    let response = proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(upstream.calls().len(), 1);
    assert!(s.idp.seen().is_empty());
}

#[test]
fn rotates_the_session_cookie_onto_the_proxied_response() {
    let idp = Idp::new(IdpMode::Issues);
    let store: Arc<dyn SessionStore> = Arc::new(
        EncryptedCookieSessionStore::builder("0123456789abcdef0123456789abcdef")
            .build()
            .unwrap(),
    );
    let bff = make_bff(&idp, Arc::clone(&store), None);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&bff, &upstream);
    let value = seed_expiring(store.as_ref());

    let response = proxied.send(get("/api/things", &value));

    let cookies = set_cookies(&response);
    let cookie = cookies.first().unwrap();
    assert!(cookie.starts_with(&format!("{SESSION}=")));
    assert!(!cookie.contains(&value));
    let rotated = crate::cookie_value(&response, SESSION).unwrap();
    assert_eq!(
        access_token_of(store.as_ref(), &rotated).as_deref(),
        Some("access-2")
    );
}

#[test]
fn keeps_the_op_session_id_across_a_refresh() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);
    let mut data = session_data(Duration::from_secs(5));
    data.sid = Some("op-session-1".to_owned());
    let value = run(s.store.create(data)).unwrap();

    proxied.send(get("/api/things", &value));

    let destroyed = run(s
        .store
        .destroy_by_logout(&LogoutCriteria::new(None, Some("op-session-1".to_owned()))))
    .unwrap();
    assert_eq!(destroyed, 1);
    assert!(run(s.store.read(&value)).unwrap().is_none());
}

// CSRF parity

#[test]
fn rejects_a_credentialed_request_without_the_csrf_header() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied
        .send(Req::get("/api/things").cookie(&format!("{SESSION}={}", seed(s.store.as_ref()))));

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(json(&response)["error"], "csrf_validation_failed");
    assert!(upstream.calls().is_empty());
}

#[test]
fn honors_a_custom_csrf_header_name() {
    let idp = Idp::new(IdpMode::Issues);
    let store = Arc::new(MemorySessionStore::new());
    let bff = make_bff(
        &idp,
        store.clone(),
        Some(CsrfOptions {
            header_name: "x-handler".to_owned(),
            ..CsrfOptions::default()
        }),
    );
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&bff, &upstream);
    let cookie = format!("{SESSION}={}", seed(store.as_ref()));

    let rejected = proxied.send(Req::get("/api/things").cookie(&cookie));
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

    let accepted = proxied.send(
        Req::get("/api/things")
            .cookie(&cookie)
            .header("x-handler", "1"),
    );
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(upstream.calls()[0].header("x-handler"), None);
}

#[test]
fn forwards_without_a_csrf_header_when_csrf_is_disabled() {
    let idp = Idp::new(IdpMode::Issues);
    let store = Arc::new(MemorySessionStore::new());
    let bff = make_bff(&idp, store.clone(), Some(CsrfOptions::disabled()));
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&bff, &upstream);

    let response = proxied
        .send(Req::get("/api/things").cookie(&format!("{SESSION}={}", seed(store.as_ref()))));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(upstream.calls().len(), 1);
}

#[test]
fn an_inbound_authorization_never_reaches_the_upstream_without_a_session() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(
        Req::get("/api/things")
            .header("x-csrf", "1")
            .header("authorization", "Bearer machine-token"),
    );

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(upstream.calls().is_empty());
}

#[test]
fn maps_the_path_as_sent_when_mounted_in_a_nested_router() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::mounted(
        &s.bff,
        UPSTREAM,
        ProxyOptions::new(),
        &upstream,
        |handler| axum::Router::new().nest("/api", axum::Router::new().route("/{*rest}", handler)),
    );

    let response = proxied.send(get("/api/things", &seed(s.store.as_ref())));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        first_url(&upstream),
        "https://api.example.test/v1/api/things"
    );
}

#[test]
fn refuses_a_target_naming_another_host_than_host_without_calling_upstream() {
    let s = setup(IdpMode::Issues);
    let upstream = Upstream::ok();
    let proxied = Proxied::api(&s.bff, &upstream);

    let response = proxied.send(
        Req::get("http://localhost/api/things")
            .header("host", "evil.test")
            .cookie(&format!("{SESSION}={}", seed(s.store.as_ref())))
            .header("x-csrf", "1"),
    );

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(upstream.calls().is_empty());
}

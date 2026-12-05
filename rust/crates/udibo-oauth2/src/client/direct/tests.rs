#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::collections::VecDeque;

use async_trait::async_trait;
use futures_executor::block_on;
use futures_util::future::join_all;
use http::{Response, StatusCode};
use serde_json::json;

use super::*;
use crate::client::{MemoryAuthRequestStorage, MemoryDiscoveryCache, MemoryRefreshTokenStorage};
use crate::crypto::base64url_decode;
use crate::transport::{HttpError, HttpLimits};

const ISSUER: &str = "https://auth.example";
const TOKEN: &str = "https://auth.example/token";
const AUTHORIZE: &str = "https://auth.example/authorize";
const REDIRECT: &str = "https://app.example/callback";

#[derive(Debug)]
struct TestClock(Mutex<SystemTime>);

impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        )))
    }

    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

#[derive(Clone, Debug)]
struct Sent {
    method: Method,
    headers: HeaderMap,
    body: String,
}

impl Sent {
    fn form(&self) -> Vec<(String, String)> {
        form_urlencoded::parse(self.body.as_bytes())
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect()
    }

    fn field(&self, name: &str) -> Option<String> {
        self.form()
            .into_iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|value| value.to_str().unwrap())
    }
}

type Reply = Result<Response<Bytes>, HttpError>;

#[derive(Default)]
struct FakeHttp {
    sent: Mutex<Vec<Sent>>,
    replies: Mutex<VecDeque<(String, Reply)>>,
}

impl FakeHttp {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn reply(&self, url: &str, reply: Reply) {
        self.replies
            .lock()
            .unwrap()
            .push_back((url.to_owned(), reply));
    }

    fn json(&self, url: &str, status: u16, body: Value) {
        self.reply(url, Ok(json_response(status, &body)));
    }

    fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().clone()
    }
}

fn json_response(status: u16, body: &Value) -> Response<Bytes> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Bytes::from(body.to_string()))
        .unwrap()
}

async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|context| {
        if yielded {
            std::task::Poll::Ready(())
        } else {
            yielded = true;
            context.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    })
    .await;
}

#[async_trait]
impl HttpClient for FakeHttp {
    async fn send(
        &self,
        request: Request<Bytes>,
        _limits: HttpLimits,
    ) -> Result<Response<Bytes>, HttpError> {
        let url = request.uri().to_string();
        self.sent.lock().unwrap().push(Sent {
            method: request.method().clone(),
            headers: request.headers().clone(),
            body: String::from_utf8(request.body().to_vec()).unwrap(),
        });
        yield_once().await;
        let mut replies = self.replies.lock().unwrap();
        let index = replies
            .iter()
            .position(|(expected, _)| *expected == url)
            .unwrap_or_else(|| panic!("no reply queued for {url}"));
        replies.remove(index).unwrap().1
    }
}

fn metadata(issuer: &str) -> Value {
    json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
    })
}

fn token(access_token: &str, refresh_token: Option<&str>) -> Value {
    let mut body = json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "scope": "read",
    });
    if let Some(refresh_token) = refresh_token {
        body["refresh_token"] = json!(refresh_token);
    }
    body
}

struct Setup {
    http: Arc<FakeHttp>,
    clock: Arc<TestClock>,
    requests: Arc<MemoryAuthRequestStorage>,
    refresh: Arc<MemoryRefreshTokenStorage>,
    tokens: Arc<MemoryTokenStorage>,
}

impl Setup {
    fn new() -> Self {
        Self {
            http: FakeHttp::new(),
            clock: TestClock::new(),
            requests: Arc::new(MemoryAuthRequestStorage::new()),
            refresh: Arc::new(MemoryRefreshTokenStorage::new()),
            tokens: Arc::new(MemoryTokenStorage::new()),
        }
    }

    fn options(&self) -> DirectClientOptions {
        DirectClientOptions::new("app", Arc::clone(&self.http) as Arc<dyn HttpClient>)
            .with_clock(Arc::clone(&self.clock) as Arc<dyn Clock>)
            .with_redirect_uri(REDIRECT)
            .with_auth_request_storage(Arc::clone(&self.requests) as Arc<dyn AuthRequestStorage>)
            .with_refresh_token_storage(Arc::clone(&self.refresh) as Arc<dyn RefreshTokenStorage>)
            .with_token_storage(Arc::clone(&self.tokens) as Arc<dyn TokenStorage>)
    }

    fn endpoints(&self) -> DirectClient {
        DirectClient::new(
            self.options().with_endpoints(
                AuthorizationServerEndpoints::new()
                    .with_authorization(AUTHORIZE)
                    .with_token(TOKEN),
            ),
        )
        .unwrap()
    }

    fn issuer(&self) -> DirectClient {
        DirectClient::new(self.options().with_issuer(ISSUER)).unwrap()
    }

    fn discovers(&self, body: Value) {
        self.http.json(
            "https://auth.example/.well-known/oauth-authorization-server",
            200,
            body,
        );
    }
}

fn events(client: &DirectClient) -> (Arc<Mutex<Vec<String>>>, Subscription) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    let subscription = client.subscribe(move |event| {
        let name = match event {
            ClientEvent::Authenticated { .. } => "authenticated".to_owned(),
            ClientEvent::TokenRefreshed { .. } => "token_refreshed".to_owned(),
            ClientEvent::LoggedOut { reason } => format!("logged_out:{}", reason.as_str()),
            ClientEvent::Error { error } => format!("error:{}", error.code().as_str()),
        };
        sink.lock().unwrap().push(name);
    });
    (seen, subscription)
}

fn query(url: &str) -> Vec<(String, String)> {
    Url::parse(url)
        .unwrap()
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

fn param(url: &str, name: &str) -> Option<String> {
    query(url)
        .into_iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value)
}

fn refused(options: DirectClientOptions) -> String {
    DirectClient::new(options)
        .unwrap_err()
        .description()
        .unwrap()
        .to_owned()
}

#[test]
fn refuses_an_unusable_configuration() {
    let setup = Setup::new();
    let endpoints = |url: &str| AuthorizationServerEndpoints::new().with_token(url);
    assert!(
        refused(
            setup
                .options()
                .with_issuer(ISSUER)
                .with_endpoints(endpoints(TOKEN))
        )
        .contains("not both")
    );
    assert!(refused(setup.options().with_client_secret("")).contains("empty"));
    assert!(
        refused(
            setup
                .options()
                .with_authorization_param("Redirect_URI", "x")
        )
        .contains("\"Redirect_URI\"")
    );
    assert!(
        refused(
            setup
                .options()
                .with_authorization_param("redirect.uri", "x")
        )
        .contains("letters, digits")
    );
    assert!(
        refused(
            setup
                .options()
                .with_endpoints(endpoints("http://auth.example/token"))
        )
        .contains("must use https")
    );
    assert!(
        refused(
            setup
                .options()
                .with_endpoints(endpoints("javascript:alert(1)"))
        )
        .contains("must use https")
    );
    assert!(refused(setup.options().with_issuer("/relative")).contains("absolute URL"));
    for loopback in [
        "http://localhost:9000/token",
        "http://api.localhost/token",
        "http://127.0.0.2/token",
        "http://[::1]/token",
    ] {
        assert!(DirectClient::new(setup.options().with_endpoints(endpoints(loopback))).is_ok());
    }
    assert!(
        DirectClient::new(
            setup
                .options()
                .with_endpoints(endpoints("http://idp:9000/token"))
                .with_allow_insecure_endpoints(true)
        )
        .is_ok()
    );
}

#[test]
fn login_builds_a_pkce_authorize_url_and_stores_the_request() {
    let setup = Setup::new();
    let client = DirectClient::new(
        setup
            .options()
            .with_scope("openid read")
            .with_authorization_param("audience", "api")
            .with_authorization_param("prompt", "none")
            .with_endpoints(
                AuthorizationServerEndpoints::new()
                    .with_authorization(format!("{AUTHORIZE}?tenant=a&STATE=x&client_id=evil")),
            ),
    )
    .unwrap();
    let redirect = block_on(
        client.login(
            LoginOptions::new()
                .with_return_to("/dashboard")
                .with_prompt("login")
                .with_extra_param("audience", "other"),
        ),
    )
    .unwrap();
    let params = query(&redirect.url);
    let names: Vec<&str> = params.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "tenant",
            "response_type",
            "client_id",
            "state",
            "code_challenge",
            "code_challenge_method",
            "redirect_uri",
            "scope",
            "audience",
            "prompt"
        ]
    );
    assert_eq!(param(&redirect.url, "client_id").unwrap(), "app");
    assert_eq!(param(&redirect.url, "state").unwrap(), redirect.state);
    assert_eq!(param(&redirect.url, "redirect_uri").unwrap(), REDIRECT);
    assert_eq!(param(&redirect.url, "scope").unwrap(), "openid read");
    assert_eq!(param(&redirect.url, "audience").unwrap(), "other");
    assert_eq!(param(&redirect.url, "prompt").unwrap(), "login");
    assert!(redirect.url.contains("scope=openid+read"));

    let record = block_on(setup.requests.get(&redirect.state))
        .unwrap()
        .unwrap();
    assert_eq!(
        param(&redirect.url, "code_challenge").unwrap(),
        generate_code_challenge(record.code_verifier.expose_secret())
    );
    assert_eq!(record.return_to.as_deref(), Some("/dashboard"));
    assert_eq!(record.scope.as_deref(), Some("openid read"));
    assert_eq!(record.created_at, setup.clock.now());
}

#[test]
fn login_moves_the_authorize_url_and_redirect_uri_to_an_origin() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let redirect =
        block_on(client.login(LoginOptions::new().with_origin("https://preview.example:8443")))
            .unwrap();
    assert!(
        redirect
            .url
            .starts_with("https://preview.example:8443/authorize?")
    );
    assert_eq!(
        param(&redirect.url, "redirect_uri").unwrap(),
        "https://preview.example:8443/callback"
    );
    let error = block_on(client.login(LoginOptions::new().with_origin("http://preview.example")))
        .unwrap_err();
    assert!(error.description().unwrap().contains("must use https"));
}

#[test]
fn login_refuses_owned_parameters_and_a_missing_store() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let error = block_on(client.login(LoginOptions::new().with_extra_param("Code_Challenge", "x")))
        .unwrap_err();
    assert!(error.description().unwrap().contains("\"Code_Challenge\""));

    let bare = DirectClient::new(
        DirectClientOptions::new("app", Arc::clone(&setup.http) as Arc<dyn HttpClient>)
            .with_endpoints(AuthorizationServerEndpoints::new().with_authorization(AUTHORIZE)),
    )
    .unwrap();
    let error = block_on(bare.login(LoginOptions::new())).unwrap_err();
    assert!(
        error
            .description()
            .unwrap()
            .contains("auth-request storage")
    );
    let other = Arc::new(MemoryAuthRequestStorage::new());
    let redirect = block_on(
        bare.login(
            LoginOptions::new()
                .with_auth_request_storage(Arc::clone(&other) as Arc<dyn AuthRequestStorage>),
        ),
    )
    .unwrap();
    assert!(block_on(other.get(&redirect.state)).unwrap().is_some());
}

#[test]
fn discovers_endpoints_and_keeps_them_for_the_ttl() {
    let setup = Setup::new();
    let client = setup.issuer();
    assert_eq!(client.authorization_endpoint(), None);
    setup.discovers(metadata(ISSUER));
    let metadata_seen = block_on(client.discover()).unwrap();
    assert_eq!(metadata_seen.issuer, ISSUER);
    assert_eq!(client.authorization_endpoint().as_deref(), Some(AUTHORIZE));
    block_on(client.login(LoginOptions::new())).unwrap();
    setup
        .clock
        .advance(DEFAULT_DISCOVERY_TTL - Duration::from_secs(1));
    block_on(client.discover()).unwrap();
    assert_eq!(setup.http.sent().len(), 1);
    setup.clock.advance(Duration::from_secs(1));
    setup.discovers(metadata(ISSUER));
    block_on(client.discover()).unwrap();
    assert_eq!(setup.http.sent().len(), 2);
    assert_eq!(
        setup.http.sent()[0].header("accept"),
        Some("application/json")
    );
}

#[test]
fn falls_back_to_openid_configuration_and_follows_redirects() {
    let setup = Setup::new();
    let client = setup.issuer();
    setup.http.json(
        "https://auth.example/.well-known/oauth-authorization-server",
        404,
        json!({}),
    );
    setup.http.reply(
        "https://auth.example/.well-known/openid-configuration",
        Ok(Response::builder()
            .status(StatusCode::FOUND)
            .header(LOCATION, "/moved/openid-configuration")
            .body(Bytes::new())
            .unwrap()),
    );
    setup.http.json(
        "https://auth.example/moved/openid-configuration",
        200,
        metadata(ISSUER),
    );
    assert_eq!(block_on(client.discover()).unwrap().issuer, ISSUER);
    assert_eq!(setup.http.sent().len(), 3);
}

#[test]
fn refuses_a_document_for_another_issuer_or_with_an_insecure_endpoint() {
    let setup = Setup::new();
    let client = setup.issuer();
    setup.discovers(metadata("https://evil.example"));
    setup.http.json(
        "https://auth.example/.well-known/openid-configuration",
        200,
        json!({"issuer": ISSUER, "token_endpoint": "http://auth.example/token"}),
    );
    let error = block_on(client.discover()).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Server);
    assert!(error.description().unwrap().contains("token_endpoint"));
    assert!(client.metadata().is_none());

    setup.discovers(json!({"token_endpoint": TOKEN}));
    setup.http.json(
        "https://auth.example/.well-known/openid-configuration",
        503,
        json!({}),
    );
    let error = block_on(client.discover()).unwrap_err();
    assert_eq!(error.description(), Some("discovery endpoint: HTTP 503"));

    setup.discovers(metadata("https://evil.example"));
    setup.http.reply(
        "https://auth.example/.well-known/openid-configuration",
        Err(HttpError::Timeout),
    );
    let error = block_on(client.discover()).unwrap_err();
    assert_eq!(error.code(), ErrorCode::TemporarilyUnavailable);

    let explicit = setup.endpoints();
    assert!(
        block_on(explicit.discover())
            .unwrap_err()
            .description()
            .unwrap()
            .contains("needs an issuer")
    );
}

#[test]
fn clients_sharing_a_discovery_cache_fetch_once() {
    let setup = Setup::new();
    let cache = Arc::new(MemoryDiscoveryCache::new());
    let build = || {
        DirectClient::new(
            setup
                .options()
                .with_issuer(ISSUER)
                .with_discovery_cache(Arc::clone(&cache) as Arc<dyn DiscoveryCache>),
        )
        .unwrap()
    };
    setup.discovers(metadata(ISSUER));
    let (first, second) = (build(), build());
    block_on(join_all([first.discover(), second.discover()]));
    assert_eq!(setup.http.sent().len(), 1);
    assert_eq!(second.authorization_endpoint().as_deref(), Some(AUTHORIZE));
}

fn sign_in(client: &DirectClient, return_to: &str) -> String {
    let redirect = block_on(client.login(LoginOptions::new().with_return_to(return_to))).unwrap();
    redirect.state
}

#[test]
fn the_callback_exchanges_the_code_and_stores_the_session() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let (seen, _keep) = events(&client);
    let state = sign_in(&client, "https://evil.example/");
    let verifier = block_on(setup.requests.get(&state))
        .unwrap()
        .unwrap()
        .code_verifier;
    setup
        .http
        .json(TOKEN, 200, token("access-1", Some("refresh-1")));
    let result = block_on(client.handle_authorization_callback(
        &format!("?code=the-code&state={state}"),
        &VerifyIssuerOptions::new(),
    ))
    .unwrap();
    assert_eq!(result.tokens.access_token.expose_secret(), "access-1");
    assert_eq!(result.return_to.as_deref(), Some("/"));
    assert_eq!(
        result.tokens.access_token_expires_at,
        Some(setup.clock.now() + Duration::from_secs(3600))
    );
    let sent = &setup.http.sent()[0];
    assert_eq!(sent.method, Method::POST);
    assert_eq!(
        sent.header("content-type"),
        Some("application/x-www-form-urlencoded")
    );
    assert_eq!(sent.header("authorization"), None);
    assert_eq!(
        sent.form(),
        [
            ("grant_type".to_owned(), "authorization_code".to_owned()),
            ("code".to_owned(), "the-code".to_owned()),
            (
                "code_verifier".to_owned(),
                verifier.expose_secret().to_owned()
            ),
            ("redirect_uri".to_owned(), REDIRECT.to_owned()),
            ("client_id".to_owned(), "app".to_owned()),
        ]
    );
    assert_eq!(
        block_on(setup.refresh.get())
            .unwrap()
            .unwrap()
            .expose_secret(),
        "refresh-1"
    );
    assert!(block_on(setup.requests.get(&state)).unwrap().is_none());
    assert_eq!(*seen.lock().unwrap(), ["authenticated"]);
}

#[test]
fn a_duplicate_callback_shares_the_first_exchange() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let state = sign_in(&client, "/home");
    setup.http.json(TOKEN, 200, token("access-1", None));
    let params = format!("code=c&state={state}");
    let options = VerifyIssuerOptions::new();
    let results = block_on(join_all([
        client.handle_authorization_callback(&params, &options),
        client.handle_authorization_callback(&params, &options),
    ]));
    assert!(results.iter().all(Result::is_ok));
    assert_eq!(setup.http.sent().len(), 1);
    assert!(client.lock().callbacks.is_empty());
    let again = block_on(client.handle_authorization_callback(&params, &options)).unwrap_err();
    assert_eq!(again.code(), ErrorCode::InvalidGrant);
}

#[test]
fn the_callback_reports_an_error_response_as_its_code() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let (seen, _keep) = events(&client);
    let error = block_on(client.handle_authorization_callback(
        "error=login_required&error_description=sign+in&state=s",
        &VerifyIssuerOptions::new(),
    ))
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::LoginRequired);
    assert_eq!(error.description(), Some("sign in"));
    assert_eq!(*seen.lock().unwrap(), ["error:login_required"]);
    assert!(setup.http.sent().is_empty());

    for (params, message) in [("state=s", "`code`"), ("code=c", "`state`")] {
        let error =
            block_on(client.handle_authorization_callback(params, &VerifyIssuerOptions::new()))
                .unwrap_err();
        assert!(error.description().unwrap().contains(message));
    }
}

#[test]
fn the_callback_refuses_unknown_and_expired_state() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let error = block_on(
        client.handle_authorization_callback("code=c&state=unknown", &VerifyIssuerOptions::new()),
    )
    .unwrap_err();
    assert_eq!(error.description(), Some("unknown state parameter"));
    let state = sign_in(&client, "/");
    setup
        .clock
        .advance(DEFAULT_AUTH_REQUEST_TTL + Duration::from_millis(1));
    let error = block_on(client.exchange_authorization_code("c", &state, &ExchangeOptions::new()))
        .unwrap_err();
    assert_eq!(error.description(), Some("authorization request expired"));
    assert!(block_on(setup.requests.get(&state)).unwrap().is_none());
}

#[test]
fn checks_the_response_issuer_against_the_discovered_one() {
    let setup = Setup::new();
    let client = setup.issuer();
    let mut document = metadata(ISSUER);
    document["authorization_response_iss_parameter_supported"] = json!(true);
    setup.discovers(document);
    let verify = |params: &str, options: &VerifyIssuerOptions| {
        block_on(client.verify_authorization_response_issuer(params, options))
    };
    let none = VerifyIssuerOptions::new();
    assert!(verify("iss=https%3A%2F%2Fauth.example", &none).is_ok());
    for params in [
        "",
        "iss=https%3A%2F%2Fauth.example%2F",
        "iss=https%3A%2F%2Fauth.example&iss=https%3A%2F%2Fauth.example",
    ] {
        assert_eq!(
            verify(params, &none).unwrap_err().code(),
            ErrorCode::InvalidRequest
        );
    }
    let moved = VerifyIssuerOptions::new().with_origin("https://preview.example");
    assert!(verify("iss=https%3A%2F%2Fpreview.example", &moved).is_ok());

    let (seen, _keep) = events(&client);
    let error = block_on(
        client
            .handle_authorization_callback("code=c&state=s&iss=https%3A%2F%2Fevil.example", &none),
    )
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
    let error = block_on(client.handle_authorization_callback(
        "error=access_denied&iss=https%3A%2F%2Fevil.example",
        &none,
    ))
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
    assert_eq!(
        *seen.lock().unwrap(),
        ["error:invalid_request", "error:invalid_request"]
    );
    assert!(
        setup
            .http
            .sent()
            .iter()
            .all(|sent| sent.method == Method::GET)
    );
}

#[test]
fn a_missing_issuer_is_accepted_unless_advertised() {
    let setup = Setup::new();
    let client = setup.issuer();
    setup.discovers(metadata(ISSUER));
    assert!(
        block_on(
            client.verify_authorization_response_issuer("code=c", &VerifyIssuerOptions::new())
        )
        .is_ok()
    );
    let explicit = setup.endpoints();
    assert!(
        block_on(explicit.verify_authorization_response_issuer(
            "iss=https%3A%2F%2Fanything.example",
            &VerifyIssuerOptions::new()
        ))
        .is_ok()
    );
}

#[test]
fn exchange_returns_the_recorded_request_without_storing_tokens() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let (seen, _keep) = events(&client);
    let mut record = AuthRequestRecord::new("verifier", setup.clock.now());
    record.return_to = Some("https://elsewhere.example/".to_owned());
    record.max_age = Some(None);
    record.scope_forwarded = Some(true);
    record.replaces_session = Some("old-session".into());
    block_on(setup.requests.set("s", record)).unwrap();
    setup
        .http
        .json(TOKEN, 200, token("access", Some("refresh")));
    let result = block_on(client.exchange_authorization_code(
        "c",
        "s",
        &ExchangeOptions::new().with_redirect_uri("https://bff.example/cb"),
    ))
    .unwrap();
    assert_eq!(
        result.return_to.as_deref(),
        Some("https://elsewhere.example/")
    );
    assert_eq!(result.max_age, Some(None));
    assert_eq!(result.scope_forwarded, Some(true));
    assert_eq!(
        result.replaces_session.unwrap().expose_secret(),
        "old-session"
    );
    assert_eq!(result.refresh_token.unwrap().expose_secret(), "refresh");
    assert_eq!(result.raw["scope"], "read");
    assert_eq!(
        setup.http.sent()[0].field("redirect_uri").as_deref(),
        Some("https://bff.example/cb")
    );
    assert!(block_on(setup.tokens.get()).unwrap().is_none());
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_confidential_client_authenticates_with_basic_and_gets_client_credentials() {
    let setup = Setup::new();
    let client = DirectClient::new(
        setup
            .options()
            .with_client_secret("s3cret")
            .with_scope("jobs")
            .with_endpoints(AuthorizationServerEndpoints::new().with_token(TOKEN)),
    )
    .unwrap();
    let (seen, _keep) = events(&client);
    setup.http.json(TOKEN, 200, token("machine", None));
    let tokens = block_on(client.get_client_credentials_token(None)).unwrap();
    assert_eq!(tokens.access_token.expose_secret(), "machine");
    let sent = &setup.http.sent()[0];
    assert_eq!(
        sent.header("authorization"),
        Some(encode_basic_auth("app", "s3cret").as_str())
    );
    assert_eq!(sent.field("client_id"), None);
    assert_eq!(sent.field("scope").as_deref(), Some("jobs"));
    assert_eq!(
        block_on(setup.tokens.get())
            .unwrap()
            .unwrap()
            .access_token
            .expose_secret(),
        "machine"
    );
    assert_eq!(*seen.lock().unwrap(), ["authenticated"]);

    let public = setup.endpoints();
    assert_eq!(
        block_on(public.get_client_credentials_token(Some("x")))
            .unwrap_err()
            .code(),
        ErrorCode::UnauthorizedClient
    );
}

#[test]
fn maps_token_endpoint_failures() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let exchange = || block_on(client.exchange_refresh_token("r")).unwrap_err();
    setup.http.json(
        TOKEN,
        400,
        json!({"error": "invalid_grant", "error_description": "used"}),
    );
    let error = exchange();
    assert_eq!(
        (error.code(), error.description()),
        (ErrorCode::InvalidGrant, Some("used"))
    );
    setup.http.json(TOKEN, 200, json!({"token_type": "Bearer"}));
    assert_eq!(exchange().code(), ErrorCode::Server);
    setup.http.reply(
        TOKEN,
        Ok(Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(LOCATION, "https://evil.example/token")
            .body(Bytes::new())
            .unwrap()),
    );
    assert!(exchange().description().unwrap().contains("redirect"));
    setup.http.reply(
        TOKEN,
        Err(HttpError::Refused {
            reason: "private address".to_owned(),
        }),
    );
    assert_eq!(exchange().code(), ErrorCode::Server);
    setup.http.reply(
        TOKEN,
        Err(HttpError::transport(std::io::Error::other("reset\r\n"))),
    );
    let error = exchange();
    assert_eq!(error.code(), ErrorCode::TemporarilyUnavailable);
    assert_eq!(
        error.description(),
        Some("could not reach the token endpoint (request failed: reset)")
    );
    assert_eq!(setup.http.sent().len(), 5);
    let missing = DirectClient::new(setup.options()).unwrap();
    assert!(
        block_on(missing.exchange_refresh_token("r"))
            .unwrap_err()
            .description()
            .unwrap()
            .contains("token endpoint is not configured")
    );
}

fn signed_in(setup: &Setup, access_expires_in: u64) -> DirectClient {
    let client = setup.endpoints();
    let mut body = token("access-0", Some("refresh-0"));
    body["expires_in"] = json!(access_expires_in);
    let state = sign_in(&client, "/");
    setup.http.json(TOKEN, 200, body);
    block_on(client.handle_authorization_callback(
        &format!("code=c&state={state}"),
        &VerifyIssuerOptions::new(),
    ))
    .unwrap();
    client
}

#[test]
fn refresh_rotates_the_session_and_keeps_an_unrotated_refresh_token() {
    let setup = Setup::new();
    let client = signed_in(&setup, 3600);
    let (seen, _keep) = events(&client);
    setup.http.json(TOKEN, 200, token("access-1", None));
    assert_eq!(
        block_on(client.refresh()).unwrap().expose_secret(),
        "access-1"
    );
    let sent = setup.http.sent();
    assert_eq!(sent[1].field("refresh_token").as_deref(), Some("refresh-0"));
    assert_eq!(
        block_on(setup.refresh.get())
            .unwrap()
            .unwrap()
            .expose_secret(),
        "refresh-0"
    );
    assert_eq!(*seen.lock().unwrap(), ["token_refreshed"]);
}

#[test]
fn concurrent_refreshes_share_one_request() {
    let setup = Setup::new();
    let client = signed_in(&setup, 3600);
    setup
        .http
        .json(TOKEN, 200, token("access-1", Some("refresh-1")));
    let results = block_on(join_all([
        client.refresh(),
        client.refresh(),
        client.refresh(),
    ]));
    assert!(
        results
            .iter()
            .all(|result| result.as_ref().unwrap().expose_secret() == "access-1")
    );
    assert_eq!(setup.http.sent().len(), 2);
    setup
        .http
        .json(TOKEN, 200, token("access-2", Some("refresh-2")));
    assert_eq!(
        block_on(client.refresh()).unwrap().expose_secret(),
        "access-2"
    );
}

#[test]
fn a_dead_refresh_token_clears_the_session() {
    let setup = Setup::new();
    let client = signed_in(&setup, 3600);
    let (seen, _keep) = events(&client);
    setup
        .http
        .json(TOKEN, 400, json!({"error": "invalid_grant"}));
    assert_eq!(
        block_on(client.refresh()).unwrap_err().code(),
        ErrorCode::InvalidGrant
    );
    assert!(block_on(setup.tokens.get()).unwrap().is_none());
    assert!(block_on(setup.refresh.get()).unwrap().is_none());
    assert_eq!(*seen.lock().unwrap(), ["logged_out:invalid_grant"]);
    assert_eq!(
        block_on(client.refresh()).unwrap_err().description(),
        Some("no refresh token available")
    );
}

#[test]
fn retries_once_with_a_refresh_token_another_client_rotated() {
    let setup = Setup::new();
    let client = signed_in(&setup, 3600);
    let (seen, _keep) = events(&client);
    setup
        .http
        .json(TOKEN, 400, json!({"error": "invalid_grant"}));
    let rotate = async {
        yield_once().await;
        setup.refresh.set("refresh-elsewhere".into()).await.unwrap();
        setup.http.json(TOKEN, 200, token("access-1", None));
    };
    let ((), result) = block_on(futures_util::future::join(rotate, client.refresh()));
    assert_eq!(result.unwrap().expose_secret(), "access-1");
    assert_eq!(
        setup.http.sent()[2].field("refresh_token").as_deref(),
        Some("refresh-elsewhere")
    );
    assert_eq!(*seen.lock().unwrap(), ["token_refreshed"]);
}

#[test]
fn a_transient_refresh_failure_reports_an_error_and_keeps_the_session() {
    let setup = Setup::new();
    let client = signed_in(&setup, 3600);
    let (seen, _keep) = events(&client);
    setup.http.reply(TOKEN, Err(HttpError::Timeout));
    assert_eq!(
        block_on(client.refresh()).unwrap_err().code(),
        ErrorCode::TemporarilyUnavailable
    );
    assert!(block_on(setup.refresh.get()).unwrap().is_some());
    assert_eq!(*seen.lock().unwrap(), ["error:temporarily_unavailable"]);
}

#[test]
fn reviving_a_session_without_a_bundle_also_authenticates() {
    let setup = Setup::new();
    let client = setup.endpoints();
    block_on(setup.refresh.set("kept".into())).unwrap();
    let (seen, _keep) = events(&client);
    setup.http.json(TOKEN, 200, token("access-1", None));
    assert_eq!(
        block_on(client.get_access_token()).unwrap().expose_secret(),
        "access-1"
    );
    assert_eq!(*seen.lock().unwrap(), ["token_refreshed", "authenticated"]);
}

#[test]
fn get_access_token_refreshes_within_30_seconds_of_expiry() {
    let setup = Setup::new();
    let client = signed_in(&setup, 60);
    assert_eq!(
        block_on(client.get_access_token()).unwrap().expose_secret(),
        "access-0"
    );
    setup.clock.advance(Duration::from_secs(30));
    setup.http.json(TOKEN, 200, token("access-1", None));
    assert_eq!(
        block_on(client.get_access_token()).unwrap().expose_secret(),
        "access-1"
    );
    let url = Url::parse("https://api.example/orders").unwrap();
    let headers = block_on(client.get_authorization_headers(&Method::GET, &url)).unwrap();
    assert_eq!(headers[AUTHORIZATION], "Bearer access-1");
    assert!(headers.get(DPOP).is_none());
}

fn proof_claims(proof: &str) -> Value {
    let payload = proof.split('.').nth(1).unwrap();
    serde_json::from_slice(&base64url_decode(payload).unwrap()).unwrap()
}

#[test]
fn dpop_retries_with_the_servers_nonce_and_binds_requests() {
    let setup = Setup::new();
    let client = DirectClient::new(
        setup
            .options()
            .with_client_secret("s3cret")
            .with_dpop(None)
            .with_endpoints(AuthorizationServerEndpoints::new().with_token(TOKEN)),
    )
    .unwrap();
    assert!(client.uses_dpop());
    setup.http.reply(
        TOKEN,
        Ok(Response::builder()
            .status(400)
            .header(DPOP_NONCE, "nonce-1")
            .body(Bytes::from(r#"{"error":"use_dpop_nonce"}"#))
            .unwrap()),
    );
    let mut body = token("bound", None);
    body["token_type"] = json!("dpop");
    setup.http.json(TOKEN, 200, body);
    let tokens = block_on(client.get_client_credentials_token(None)).unwrap();
    assert_eq!(tokens.token_type, TokenType::DPoP);
    let sent = setup.http.sent();
    let first = proof_claims(sent[0].header("dpop").unwrap());
    let second = proof_claims(sent[1].header("dpop").unwrap());
    assert_eq!(first["htu"], TOKEN);
    assert_eq!(first["htm"], "POST");
    assert!(first.get("nonce").is_none());
    assert_eq!(second["nonce"], "nonce-1");

    let url = Url::parse("https://api.example/orders?page=2").unwrap();
    let headers = block_on(client.get_authorization_headers(&Method::DELETE, &url)).unwrap();
    assert_eq!(headers[AUTHORIZATION], "DPoP bound");
    let claims = proof_claims(headers[DPOP].to_str().unwrap());
    assert_eq!(claims["htm"], "DELETE");
    assert_eq!(claims["htu"], "https://api.example/orders");
    assert!(claims["ath"].is_string());
}

#[test]
fn a_dpop_bound_token_needs_the_dpop_option() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let mut bundle = TokenBundle::new("bound");
    bundle.token_type = TokenType::DPoP;
    block_on(setup.tokens.set(bundle)).unwrap();
    let url = Url::parse("https://api.example/").unwrap();
    let error = block_on(client.get_authorization_headers(&Method::GET, &url)).unwrap_err();
    assert!(error.description().unwrap().contains("no DPoP option"));
}

#[test]
fn the_client_and_its_futures_are_send_and_sync() {
    fn assert_send<T: Send>(_: &T) {}
    fn assert_sync<T: Sync>() {}
    assert_sync::<DirectClient>();
    let setup = Setup::new();
    let client = setup.endpoints();
    assert_send(&client.login(LoginOptions::new()));
    assert_send(&client.refresh());
    assert_send(&client.discover());
    assert_send(&client.handle_authorization_callback("", &VerifyIssuerOptions::new()));
    assert!(format!("{client:?}").contains("client_id: \"app\""));
}

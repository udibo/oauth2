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
use crate::client::id_token_keys::tests::{
    sign_test_id_token, sign_test_token_typed, sign_with_other_key, test_jwks, test_key_set,
};
use crate::client::{MemoryAuthRequestStorage, MemoryDiscoveryCache, MemoryRefreshTokenStorage};
use crate::clock::tests::ManualClock;
use crate::crypto::base64url_decode;
use crate::transport::{HttpError, HttpLimits};

const ISSUER: &str = "https://auth.example";
const TOKEN: &str = "https://auth.example/token";
const AUTHORIZE: &str = "https://auth.example/authorize";
const REDIRECT: &str = "https://app.example/callback";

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

pub(crate) async fn yield_once() {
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
    clock: Arc<ManualClock>,
    requests: Arc<MemoryAuthRequestStorage>,
    refresh: Arc<MemoryRefreshTokenStorage>,
    tokens: Arc<MemoryTokenStorage>,
}

impl Setup {
    fn new() -> Self {
        Self {
            http: FakeHttp::new(),
            clock: ManualClock::new(),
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
            .with_id_token_keys(test_key_set())
    }

    fn endpoints(&self) -> DirectClient {
        DirectClient::new(
            self.options().with_expected_issuer(ISSUER).with_endpoints(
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
                .with_expected_issuer(ISSUER)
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
                .with_expected_issuer(ISSUER)
                .with_endpoints(endpoints("http://auth.example/token"))
        )
        .contains("must use https")
    );
    assert!(
        refused(
            setup
                .options()
                .with_expected_issuer(ISSUER)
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
        assert!(
            DirectClient::new(
                setup
                    .options()
                    .with_expected_issuer(ISSUER)
                    .with_endpoints(endpoints(loopback))
            )
            .is_ok()
        );
    }
    assert!(
        DirectClient::new(
            setup
                .options()
                .with_expected_issuer(ISSUER)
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
            .with_expected_issuer(ISSUER)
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
            .with_id_token_keys(test_key_set())
            .with_expected_issuer(ISSUER)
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
fn refuses_a_discovery_redirect_that_leaves_the_issuer_origin() {
    for location in [
        "https://other.example/metadata",
        "http://auth.example/metadata",
        "https://auth.example:8443/metadata",
    ] {
        let setup = Setup::new();
        let client = setup.issuer();
        for path in ["oauth-authorization-server", "openid-configuration"] {
            setup.http.reply(
                &format!("https://auth.example/.well-known/{path}"),
                Ok(Response::builder()
                    .status(StatusCode::FOUND)
                    .header(LOCATION, location)
                    .body(Bytes::new())
                    .unwrap()),
            );
        }
        let error = block_on(client.discover()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server, "{location}");
        assert!(
            error.description().unwrap().contains("issuer's origin"),
            "{location}: {error:?}"
        );
        assert_eq!(setup.http.sent().len(), 2, "{location}");
    }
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
}

#[test]
fn fixed_endpoints_check_the_response_issuer_against_the_expected_one() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let none = VerifyIssuerOptions::new();
    let state = sign_in(&client, "/");
    for iss in [
        "iss=https%3A%2F%2Fevil.example",
        "iss=https%3A%2F%2Fauth.example%2F",
        "iss=",
        "iss=https%3A%2F%2Fauth.example&iss=https%3A%2F%2Fauth.example",
    ] {
        let error = block_on(
            client.handle_authorization_callback(&format!("code=c&state={state}&{iss}"), &none),
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidRequest, "{iss}");
    }
    assert!(setup.http.sent().is_empty());

    let verify = |params: &str, options: &VerifyIssuerOptions| {
        block_on(client.verify_authorization_response_issuer(params, options))
    };
    assert!(verify("code=c", &none).is_ok());
    assert!(verify("iss=https%3A%2F%2Fauth.example", &none).is_ok());
    let preview = "iss=https%3A%2F%2Fpreview.example";
    let moved = VerifyIssuerOptions::new().with_origin("https://preview.example");
    assert!(verify(preview, &moved).is_ok());
    assert!(verify(preview, &none).is_err());
    assert!(setup.http.sent().is_empty());
}

#[test]
fn a_client_without_an_issuer_accepts_any_response_issuer() {
    let http = FakeHttp::new();
    let client = DirectClient::new(
        DirectClientOptions::new("app", http as Arc<dyn HttpClient>)
            .with_endpoints(AuthorizationServerEndpoints::new().with_token(TOKEN)),
    )
    .unwrap();
    assert!(
        block_on(client.verify_authorization_response_issuer(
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
    record.max_age = RecordedMaxAge::NotRequested;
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
    assert_eq!(result.max_age, RecordedMaxAge::NotRequested);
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
fn a_client_secret_post_client_sends_its_credentials_in_the_body() {
    let setup = Setup::new();
    let client = DirectClient::new(
        setup
            .options()
            .with_client_secret("s3cret")
            .with_token_endpoint_auth_method(TokenEndpointAuthMethod::ClientSecretPost)
            .with_expected_issuer(ISSUER)
            .with_endpoints(
                AuthorizationServerEndpoints::new()
                    .with_token(TOKEN)
                    .with_revocation(REVOKE),
            ),
    )
    .unwrap();
    setup.http.json(TOKEN, 200, token("machine", None));
    block_on(client.get_client_credentials_token(None)).unwrap();
    setup.http.json(REVOKE, 200, json!({}));
    block_on(client.revoke("machine", None)).unwrap();
    for sent in setup.http.sent() {
        assert_eq!(sent.header("authorization"), None);
        assert_eq!(sent.field("client_id").as_deref(), Some("app"));
        assert_eq!(sent.field("client_secret").as_deref(), Some("s3cret"));
    }
}

#[test]
fn refuses_a_token_endpoint_auth_method_for_a_public_client() {
    let setup = Setup::new();
    let error = DirectClient::new(
        setup
            .options()
            .with_token_endpoint_auth_method(TokenEndpointAuthMethod::ClientSecretPost),
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("needs a client secret"),
        "{error}"
    );
}

#[test]
fn a_confidential_client_authenticates_with_basic_and_gets_client_credentials() {
    let setup = Setup::new();
    let client = DirectClient::new(
        setup
            .options()
            .with_client_secret("s3cret")
            .with_scope("jobs")
            .with_expected_issuer(ISSUER)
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
    let exchange = || {
        block_on(client.exchange_refresh_token("r", &RefreshExchangeOptions::new())).unwrap_err()
    };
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
    let missing = DirectClient::new(setup.options().with_expected_issuer(ISSUER)).unwrap();
    assert!(
        block_on(missing.exchange_refresh_token("r", &RefreshExchangeOptions::new()))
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
fn a_refresh_that_withdraws_every_permission_stores_an_empty_scope() {
    let setup = Setup::new();
    let client = signed_in(&setup, 3600);
    let mut body = token("access-1", None);
    body["scope"] = json!("");
    setup.http.json(TOKEN, 200, body);
    block_on(client.refresh()).unwrap();
    let stored = block_on(setup.tokens.get()).unwrap().unwrap();
    assert_eq!(stored.scope.as_deref(), Some(""));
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
            .with_expected_issuer(ISSUER)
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

const REVOKE: &str = "https://auth.example/revoke";
const INTROSPECT: &str = "https://auth.example/introspect";
const DEVICE: &str = "https://auth.example/device";
const USERINFO: &str = "https://auth.example/userinfo";
const END_SESSION: &str = "https://auth.example/logout?ui=compact";

fn full_endpoints() -> AuthorizationServerEndpoints {
    AuthorizationServerEndpoints::new()
        .with_authorization(AUTHORIZE)
        .with_token(TOKEN)
        .with_revocation(REVOKE)
        .with_introspection(INTROSPECT)
        .with_device_authorization(DEVICE)
        .with_user_info(USERINFO)
        .with_end_session(END_SESSION)
}

fn full(setup: &Setup) -> DirectClient {
    DirectClient::new(
        setup
            .options()
            .with_expected_issuer(ISSUER)
            .with_endpoints(full_endpoints()),
    )
    .unwrap()
}

fn confidential(setup: &Setup) -> DirectClient {
    DirectClient::new(
        setup
            .options()
            .with_client_secret("s3cret")
            .with_expected_issuer(ISSUER)
            .with_endpoints(full_endpoints()),
    )
    .unwrap()
}

fn no_sleep() -> (PollDeviceTokenOptions, Arc<Mutex<Vec<Duration>>>) {
    let slept = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&slept);
    let options = PollDeviceTokenOptions::new(move |delay| {
        log.lock().unwrap().push(delay);
        std::future::ready(())
    });
    (options, slept)
}

fn id_token(claims: &Value) -> String {
    sign_test_id_token(claims)
}

#[test]
fn the_device_flow_polls_until_approved() {
    let setup = Setup::new();
    let client = DirectClient::new(
        setup
            .options()
            .with_scope("tv")
            .with_expected_issuer(ISSUER)
            .with_endpoints(full_endpoints()),
    )
    .unwrap();
    let (seen, _keep) = events(&client);
    setup.http.json(
        DEVICE,
        200,
        json!({
            "device_code": "dc",
            "user_code": "ABCD-EFGH",
            "verification_uri": "https://auth.example/activate",
            "expires_in": 600,
            "interval": 2,
        }),
    );
    let grant = block_on(client.start_device_authorization(None)).unwrap();
    assert_eq!(grant.user_code.expose_secret(), "ABCD-EFGH");
    assert_eq!(setup.http.sent()[0].field("scope").as_deref(), Some("tv"));
    assert_eq!(
        setup.http.sent()[0].field("client_id").as_deref(),
        Some("app")
    );

    setup
        .http
        .json(TOKEN, 400, json!({"error": "authorization_pending"}));
    setup.http.json(TOKEN, 400, json!({"error": "slow_down"}));
    setup
        .http
        .json(TOKEN, 200, token("device-access", Some("device-refresh")));
    let (options, slept) = no_sleep();
    let tokens = block_on(client.poll_device_token(
        grant.device_code.expose_secret(),
        &options.with_interval(grant.interval.unwrap()),
    ))
    .unwrap();
    assert_eq!(tokens.access_token.expose_secret(), "device-access");
    assert_eq!(
        *slept.lock().unwrap(),
        [Duration::from_secs(2), Duration::from_secs(7)]
    );
    let poll = &setup.http.sent()[1];
    assert_eq!(
        poll.field("grant_type").as_deref(),
        Some("urn:ietf:params:oauth:grant-type:device_code")
    );
    assert_eq!(poll.field("device_code").as_deref(), Some("dc"));
    assert_eq!(*seen.lock().unwrap(), ["authenticated"]);
}

#[test]
fn device_polling_gives_up_after_30_minutes_without_an_expiry() {
    let setup = Setup::new();
    let client = full(&setup);
    for _ in 0..3 {
        setup
            .http
            .json(TOKEN, 400, json!({"error": "authorization_pending"}));
    }
    let clock = Arc::clone(&setup.clock);
    let options = PollDeviceTokenOptions::new(move |delay| {
        clock.advance(delay);
        std::future::ready(())
    })
    .with_interval(600);
    assert_eq!(
        block_on(client.poll_device_token("dc", &options))
            .unwrap_err()
            .description(),
        Some("device code expired before authorization")
    );
    assert_eq!(setup.http.sent().len(), 3);
}

#[test]
fn device_polling_stops_at_the_deadline_or_a_terminal_error() {
    let setup = Setup::new();
    let client = full(&setup);
    let (options, _) = no_sleep();
    let expired = options.clone().with_expires_at(setup.clock.now());
    assert_eq!(
        block_on(client.poll_device_token("dc", &expired))
            .unwrap_err()
            .description(),
        Some("device code expired before authorization")
    );
    setup
        .http
        .json(TOKEN, 400, json!({"error": "access_denied"}));
    assert_eq!(
        block_on(client.poll_device_token("dc", &options))
            .unwrap_err()
            .code(),
        ErrorCode::AccessDenied
    );
    setup.http.json(DEVICE, 200, json!({"user_code": "x"}));
    assert!(
        block_on(client.start_device_authorization(Some("a")))
            .unwrap_err()
            .description()
            .unwrap()
            .contains("\"device_code\"")
    );
}

#[test]
fn introspection_needs_a_confidential_client() {
    let setup = Setup::new();
    assert_eq!(
        block_on(full(&setup).introspect("t", None))
            .unwrap_err()
            .code(),
        ErrorCode::UnauthorizedClient
    );
    let client = confidential(&setup);
    setup
        .http
        .json(INTROSPECT, 200, json!({"active": true, "scope": "read"}));
    let result = block_on(client.introspect("t", Some("refresh_token"))).unwrap();
    assert!(result.active);
    let sent = &setup.http.sent()[0];
    assert_eq!(
        sent.form(),
        [
            ("token".to_owned(), "t".to_owned()),
            ("token_type_hint".to_owned(), "refresh_token".to_owned()),
        ]
    );
    assert!(sent.header("authorization").unwrap().starts_with("Basic "));
}

#[test]
fn revocation_reports_the_servers_error() {
    let setup = Setup::new();
    let client = full(&setup);
    setup.http.reply(
        REVOKE,
        Ok(Response::builder().status(200).body(Bytes::new()).unwrap()),
    );
    block_on(client.revoke("t", None)).unwrap();
    assert_eq!(
        setup.http.sent()[0].form(),
        [
            ("token".to_owned(), "t".to_owned()),
            ("client_id".to_owned(), "app".to_owned()),
        ]
    );
    setup
        .http
        .json(REVOKE, 400, json!({"error": "unsupported_token_type"}));
    assert_eq!(
        block_on(client.revoke("t", Some("access_token")))
            .unwrap_err()
            .code(),
        ErrorCode::UnsupportedTokenType
    );
}

#[test]
fn user_info_sends_the_access_token() {
    let setup = Setup::new();
    let client = full(&setup);
    block_on(setup.tokens.set(TokenBundle::new("access"))).unwrap();
    setup
        .http
        .json(USERINFO, 200, json!({"sub": "user-1", "name": "Ada"}));
    let claims = block_on(client.get_user_info()).unwrap();
    assert_eq!(claims["sub"], "user-1");
    let sent = &setup.http.sent()[0];
    assert_eq!(sent.method, Method::GET);
    assert_eq!(sent.header("authorization"), Some("Bearer access"));
    setup.http.json(USERINFO, 200, json!({"sub": "user-1"}));
    assert_eq!(
        block_on(client.get_user()).unwrap().unwrap()["sub"],
        "user-1"
    );
}

#[test]
fn user_info_refuses_a_sub_that_is_not_the_id_tokens() {
    let setup = Setup::new();
    let client = full(&setup);
    let mut bundle = TokenBundle::new("access");
    bundle.id_token = Some(id_token(&json!({"sub": "user-1"})).into());
    block_on(setup.tokens.set(bundle)).unwrap();
    setup
        .http
        .json(USERINFO, 200, json!({"sub": "user-2", "name": "Ada"}));
    let error = block_on(client.get_user_info()).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Server);
    assert!(
        error
            .description()
            .unwrap()
            .contains("does not match the ID token")
    );
    setup.http.json(USERINFO, 200, json!({"name": "Ada"}));
    assert!(block_on(client.get_user_info()).is_err());
    setup
        .http
        .json(USERINFO, 200, json!({"sub": "user-1", "name": "Ada"}));
    assert_eq!(block_on(client.get_user_info()).unwrap()["name"], "Ada");
}

#[test]
fn get_user_prefers_the_id_token_and_is_none_when_signed_out() {
    let setup = Setup::new();
    let client = setup.endpoints();
    assert!(block_on(client.get_user()).unwrap().is_none());
    let mut bundle = TokenBundle::new("access");
    block_on(setup.tokens.set(bundle.clone())).unwrap();
    assert!(block_on(client.get_user()).unwrap().is_none());
    bundle.id_token = Some(id_token(&json!({"sub": "user-2"})).into());
    block_on(setup.tokens.set(bundle)).unwrap();
    assert_eq!(
        block_on(client.get_user()).unwrap().unwrap()["sub"],
        "user-2"
    );
    assert!(client.decode_id_token("nodot").is_err());
    assert!(client.decode_id_token("a.!!!.c").is_err());
    assert!(setup.http.sent().is_empty());
}

#[test]
fn session_reflects_the_stored_tokens() {
    let setup = Setup::new();
    let client = setup.endpoints();
    assert_eq!(block_on(client.get_session()), SessionState::signed_out());

    block_on(setup.refresh.set("refresh".into())).unwrap();
    let revivable = block_on(client.get_session());
    assert!(revivable.is_authenticated && revivable.user.is_none());
    assert_eq!(revivable.session_expires_in, Some(0));

    let mut bundle = TokenBundle::new("access");
    bundle.id_token = Some(id_token(&json!({"sub": "user-3"})).into());
    bundle.access_token_expires_at = Some(setup.clock.now() + Duration::from_millis(90_500));
    block_on(setup.tokens.set(bundle)).unwrap();
    let state = block_on(client.get_session());
    assert_eq!(state.session_expires_in, Some(91));
    assert_eq!(state.user.unwrap()["sub"], "user-3");
    assert_eq!(state.logout_url, None);

    setup.clock.advance(Duration::from_secs(120));
    assert_eq!(block_on(client.get_session()).session_expires_in, Some(0));
    block_on(setup.refresh.clear()).unwrap();
    assert_eq!(block_on(client.get_session()), SessionState::signed_out());
}

#[test]
fn a_session_error_reads_as_signed_out_and_is_reported() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let (seen, _keep) = events(&client);
    let mut bundle = TokenBundle::new("access");
    bundle.id_token = Some("broken".into());
    block_on(setup.tokens.set(bundle)).unwrap();
    assert_eq!(block_on(client.get_session()), SessionState::signed_out());
    assert_eq!(*seen.lock().unwrap(), ["error:server_error"]);
}

#[test]
fn renew_session_refreshes_quietly() {
    let setup = Setup::new();
    let client = signed_in(&setup, 3600);
    let (seen, _keep) = events(&client);
    setup.http.reply(TOKEN, Err(HttpError::Timeout));
    let state = block_on(client.renew_session());
    assert!(state.is_authenticated);
    assert!(seen.lock().unwrap().is_empty());
    setup
        .http
        .json(TOKEN, 400, json!({"error": "invalid_grant"}));
    assert_eq!(block_on(client.renew_session()), SessionState::signed_out());
    assert_eq!(*seen.lock().unwrap(), ["logged_out:invalid_grant"]);
}

#[test]
fn logout_revokes_clears_and_returns_the_end_session_url() {
    let setup = Setup::new();
    let client = full(&setup);
    let state = sign_in(&client, "/");
    let mut body = token("access", Some("refresh"));
    let hint = id_token(&valid_id_token());
    body["id_token"] = json!(hint);
    setup.http.json(TOKEN, 200, body);
    block_on(client.handle_authorization_callback(
        &format!("code=c&state={state}"),
        &VerifyIssuerOptions::new(),
    ))
    .unwrap();
    let (seen, _keep) = events(&client);
    setup.http.reply(REVOKE, Err(HttpError::Timeout));
    let redirect =
        block_on(client.logout(&LogoutOptions::new().with_return_to("https://app.example/bye")))
            .unwrap();
    let url = redirect.url.unwrap();
    assert_eq!(
        query(&url),
        [
            ("ui".to_owned(), "compact".to_owned()),
            ("id_token_hint".to_owned(), hint),
            (
                "post_logout_redirect_uri".to_owned(),
                "https://app.example/bye".to_owned()
            ),
        ]
    );
    let revoked = setup.http.sent().last().unwrap().clone();
    assert_eq!(revoked.field("token").as_deref(), Some("refresh"));
    assert_eq!(
        revoked.field("token_type_hint").as_deref(),
        Some("refresh_token")
    );
    assert!(block_on(setup.tokens.get()).unwrap().is_none());
    assert!(block_on(setup.refresh.get()).unwrap().is_none());
    assert_eq!(*seen.lock().unwrap(), ["logged_out:user"]);

    let local = setup.endpoints();
    assert_eq!(
        block_on(local.logout(&LogoutOptions::new())).unwrap(),
        LogoutRedirect::default()
    );
}

fn api_response(status: u16, challenge: Option<&str>, nonce: Option<&str>) -> Reply {
    let mut response = Response::builder().status(status);
    if let Some(challenge) = challenge {
        response = response.header(http::header::WWW_AUTHENTICATE, challenge);
    }
    if let Some(nonce) = nonce {
        response = response.header(DPOP_NONCE, nonce);
    }
    Ok(response.body(Bytes::from_static(b"{}")).unwrap())
}

fn api_request(authorization: Option<&str>) -> Request<Bytes> {
    let mut request = Request::post("https://api.example/jobs");
    if let Some(authorization) = authorization {
        request = request.header(AUTHORIZATION, authorization);
    }
    request
        .header("x-trace", "1")
        .body(Bytes::from_static(b"payload"))
        .unwrap()
}

const API: &str = "https://api.example/jobs";

fn limits() -> HttpLimits {
    HttpLimits::new(Duration::from_secs(30), 1 << 20)
}

#[test]
fn fetch_retries_after_refreshing_an_invalid_token() {
    let setup = Setup::new();
    let client = signed_in(&setup, 3600);
    setup.http.reply(
        API,
        api_response(401, Some(r#"bearer ERROR = "invalid_token""#), None),
    );
    setup.http.json(TOKEN, 200, token("access-1", None));
    setup.http.reply(API, api_response(200, None, None));
    let response = block_on(client.fetch(api_request(None), limits())).unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let sent = setup.http.sent();
    let calls: Vec<&Sent> = sent.iter().filter(|sent| sent.body == "payload").collect();
    assert_eq!(calls[0].header("authorization"), Some("Bearer access-0"));
    assert_eq!(calls[1].header("authorization"), Some("Bearer access-1"));
    assert_eq!(calls[1].header("x-trace"), Some("1"));
}

#[test]
fn fetch_returns_other_401s_and_leaves_set_authorization_alone() {
    let setup = Setup::new();
    let client = signed_in(&setup, 3600);
    setup
        .http
        .reply(API, api_response(401, Some("Bearer"), None));
    let response = block_on(client.fetch(api_request(None), limits())).unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    setup.http.reply(API, api_response(200, None, None));
    block_on(client.fetch(api_request(Some("Basic abc")), limits())).unwrap();
    assert_eq!(
        setup.http.sent().last().unwrap().header("authorization"),
        Some("Basic abc")
    );
    setup.http.reply(
        API,
        api_response(401, Some(r#"Bearer error="invalid_token""#), None),
    );
    setup
        .http
        .json(TOKEN, 400, json!({"error": "invalid_grant"}));
    let response = block_on(client.fetch(api_request(None), limits())).unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn fetch_retries_a_dpop_nonce_challenge() {
    let setup = Setup::new();
    let client = DirectClient::new(
        setup
            .options()
            .with_dpop(None)
            .with_expected_issuer(ISSUER)
            .with_endpoints(full_endpoints()),
    )
    .unwrap();
    let mut bundle = TokenBundle::new("bound");
    bundle.token_type = TokenType::DPoP;
    block_on(setup.tokens.set(bundle)).unwrap();
    setup.http.reply(
        API,
        api_response(
            401,
            Some(r#"DPoP error="use_dpop_nonce", algs="ES256""#),
            Some("api-nonce"),
        ),
    );
    setup.http.reply(API, api_response(200, None, None));
    let response = block_on(client.fetch(api_request(None), limits())).unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let sent = setup.http.sent();
    assert_eq!(sent[1].header("authorization"), Some("DPoP bound"));
    assert!(
        proof_claims(sent[0].header("dpop").unwrap())
            .get("nonce")
            .is_none()
    );
    assert_eq!(
        proof_claims(sent[1].header("dpop").unwrap())["nonce"],
        "api-nonce"
    );

    setup.http.reply(
        USERINFO,
        api_response(
            401,
            Some(r#"DPoP error="use_dpop_nonce""#),
            Some("ui-nonce"),
        ),
    );
    setup.http.json(USERINFO, 200, json!({"sub": "user"}));
    assert_eq!(block_on(client.get_user_info()).unwrap()["sub"], "user");
    assert_eq!(
        proof_claims(setup.http.sent()[3].header("dpop").unwrap())["nonce"],
        "ui-nonce"
    );
}

#[test]
fn rounds_seconds_until_expiry_as_typescript_does() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let at = |millis: i64| {
        if millis >= 0 {
            now + Duration::from_millis(millis.unsigned_abs())
        } else {
            now - Duration::from_millis(millis.unsigned_abs())
        }
    };
    let rounded: Vec<i64> = [1_499, 1_500, -500, -1_500, -1_501]
        .map(|millis| rounded_seconds_until(now, at(millis)))
        .to_vec();
    assert_eq!(rounded, [1, 2, 0, -1, -2]);
}

fn upstream_says_no(setup: &Setup, url: &str) {
    setup.http.json(
        url,
        400,
        json!({"error": "invalid_grant", "error_description": "upstream text"}),
    );
}

#[test]
fn every_error_the_client_returns_is_marked_upstream() {
    let mut errors: Vec<(&str, OAuth2Error)> = Vec::new();

    let setup = Setup::new();
    for path in ["oauth-authorization-server", "openid-configuration"] {
        upstream_says_no(&setup, &format!("{ISSUER}/.well-known/{path}"));
    }
    errors.push(("discover", block_on(setup.issuer().discover()).unwrap_err()));

    let setup = Setup::new();
    let client = setup.endpoints();
    let state = sign_in(&client, "/");
    upstream_says_no(&setup, TOKEN);
    errors.push((
        "authorization code exchange",
        block_on(client.handle_authorization_callback(
            &format!("code=c&state={state}"),
            &VerifyIssuerOptions::new(),
        ))
        .unwrap_err(),
    ));
    errors.push((
        "callback error parameter",
        block_on(client.handle_authorization_callback(
            "error=access_denied&error_description=upstream+text&state=s",
            &VerifyIssuerOptions::new(),
        ))
        .unwrap_err(),
    ));
    errors.push((
        "callback without a code",
        block_on(client.handle_authorization_callback("state=s", &VerifyIssuerOptions::new()))
            .unwrap_err(),
    ));
    errors.push((
        "unknown state",
        block_on(
            client.handle_authorization_callback("code=c&state=x", &VerifyIssuerOptions::new()),
        )
        .unwrap_err(),
    ));
    upstream_says_no(&setup, TOKEN);
    errors.push((
        "refresh token exchange",
        block_on(client.exchange_refresh_token("r", &RefreshExchangeOptions::new())).unwrap_err(),
    ));
    setup.http.json(TOKEN, 200, json!({"token_type": "Bearer"}));
    errors.push((
        "malformed token response",
        block_on(client.exchange_refresh_token("r", &RefreshExchangeOptions::new())).unwrap_err(),
    ));
    setup.http.reply(
        TOKEN,
        Err(HttpError::Refused {
            reason: "private address".to_owned(),
        }),
    );
    errors.push((
        "refused address",
        block_on(client.exchange_refresh_token("r", &RefreshExchangeOptions::new())).unwrap_err(),
    ));
    setup.http.reply(TOKEN, Err(HttpError::Timeout));
    errors.push((
        "timeout",
        block_on(client.exchange_refresh_token("r", &RefreshExchangeOptions::new())).unwrap_err(),
    ));
    errors.push((
        "malformed id token",
        client.decode_id_token("not-a-jwt").unwrap_err(),
    ));

    let setup = Setup::new();
    let client = signed_in(&setup, 3600);
    upstream_says_no(&setup, TOKEN);
    errors.push(("refresh", block_on(client.refresh()).unwrap_err()));

    let setup = Setup::new();
    let client = confidential(&setup);
    upstream_says_no(&setup, TOKEN);
    errors.push((
        "client credentials",
        block_on(client.get_client_credentials_token(None)).unwrap_err(),
    ));
    upstream_says_no(&setup, INTROSPECT);
    errors.push((
        "introspection",
        block_on(client.introspect("t", None)).unwrap_err(),
    ));

    let setup = Setup::new();
    let client = full(&setup);
    errors.push((
        "introspection by a public client",
        block_on(client.introspect("t", None)).unwrap_err(),
    ));
    upstream_says_no(&setup, REVOKE);
    errors.push((
        "revocation",
        block_on(client.revoke("t", None)).unwrap_err(),
    ));
    upstream_says_no(&setup, DEVICE);
    errors.push((
        "device authorization",
        block_on(client.start_device_authorization(None)).unwrap_err(),
    ));
    upstream_says_no(&setup, TOKEN);
    let (options, _) = no_sleep();
    errors.push((
        "device token polling",
        block_on(client.poll_device_token("dc", &options)).unwrap_err(),
    ));
    block_on(setup.tokens.set(TokenBundle::new("access"))).unwrap();
    upstream_says_no(&setup, USERINFO);
    errors.push(("userinfo", block_on(client.get_user_info()).unwrap_err()));

    for (operation, error) in &errors {
        assert!(error.is_upstream(), "{operation}: {error:?}");
        assert!(
            format!("{error:?}").contains("upstream: true"),
            "{operation}"
        );
    }
    assert!(
        errors
            .iter()
            .any(|(_, error)| error.code() != ErrorCode::Server),
        "the table covers codes other than server_error"
    );
}

fn exchanging(
    setup: &Setup,
    client: &DirectClient,
    claims: &Value,
    origin: Option<&str>,
) -> Result<ExchangeResult, OAuth2Error> {
    let state = sign_in(client, "/");
    let mut body = token("access", None);
    body["id_token"] = json!(id_token(claims));
    setup.http.json(TOKEN, 200, body);
    let mut options = ExchangeOptions::new();
    if let Some(origin) = origin {
        options = options.with_origin(origin);
    }
    block_on(client.exchange_authorization_code("c", &state, &options))
}

fn valid_id_token() -> Value {
    json!({
        "iss": ISSUER,
        "aud": "app",
        "sub": "user-1",
        "exp": 1_700_000_060,
        "iat": 1_700_000_000,
    })
}

fn with_claim(name: &str, value: Value) -> Value {
    let mut claims = valid_id_token();
    claims[name] = value;
    claims
}

fn issuer_client(setup: &Setup) -> DirectClient {
    setup.discovers(metadata(ISSUER));
    setup.issuer()
}

fn rejection(error: &OAuth2Error) -> &IdTokenRejected {
    std::error::Error::source(error)
        .and_then(|source| source.downcast_ref::<IdTokenRejected>())
        .unwrap_or_else(|| panic!("not an ID token refusal: {error:?}"))
}

fn refused_id_token(result: Result<ExchangeResult, OAuth2Error>, problem: &str) {
    let error = result.unwrap_err();
    assert_eq!(error.code(), ErrorCode::Server);
    assert_eq!(error.description(), Some(ID_TOKEN_REFUSED));
    let reason = rejection(&error).message();
    assert!(reason.contains(problem), "{reason}");
}

fn exchanging_raw(
    setup: &Setup,
    client: &DirectClient,
    id_token: &str,
) -> Result<ExchangeResult, OAuth2Error> {
    let state = sign_in(client, "/");
    let mut body = token("access", None);
    body["id_token"] = json!(id_token);
    setup.http.json(TOKEN, 200, body);
    block_on(client.exchange_authorization_code("c", &state, &ExchangeOptions::new()))
}

#[test]
fn an_id_token_for_this_client_from_the_issuer_that_has_not_expired_is_accepted() {
    let setup = Setup::new();
    let client = issuer_client(&setup);
    let exchanged = exchanging(&setup, &client, &valid_id_token(), None).unwrap();
    assert!(exchanged.tokens.id_token.is_some());
    exchanging(
        &setup,
        &client,
        &with_claim("aud", json!(["api", "app"])),
        None,
    )
    .unwrap_err();
    let mut two = with_claim("aud", json!(["api", "app"]));
    two["azp"] = json!("app");
    exchanging(&setup, &client, &two, None).unwrap();
}

#[test]
fn an_id_token_whose_aud_does_not_include_this_client_is_refused() {
    let setup = Setup::new();
    let client = issuer_client(&setup);
    refused_id_token(
        exchanging(
            &setup,
            &client,
            &with_claim("aud", json!(["api", "other"])),
            None,
        ),
        "does not include clientId \"app\"",
    );
}

#[test]
fn an_id_token_from_another_issuer_is_refused() {
    let setup = Setup::new();
    let client = issuer_client(&setup);
    refused_id_token(
        exchanging(
            &setup,
            &client,
            &with_claim("iss", json!("https://evil.example")),
            None,
        ),
        "the expected issuer is \"https://auth.example\"",
    );
}

#[test]
fn the_issuer_at_the_login_origin_is_accepted() {
    let setup = Setup::new();
    let client = issuer_client(&setup);
    exchanging(
        &setup,
        &client,
        &with_claim("iss", json!("https://preview.example")),
        Some("https://preview.example"),
    )
    .unwrap();
}

#[test]
fn a_client_with_endpoints_holds_iss_to_the_expected_issuer() {
    let setup = Setup::new();
    let client = setup.endpoints();
    exchanging(&setup, &client, &valid_id_token(), None).unwrap();
    refused_id_token(
        exchanging(
            &setup,
            &client,
            &with_claim("iss", json!("https://elsewhere.example")),
            None,
        ),
        "the expected issuer is \"https://auth.example\"",
    );
}

#[test]
fn an_id_token_past_exp_by_the_clock_tolerance_or_without_exp_is_refused() {
    let setup = Setup::new();
    let client = issuer_client(&setup);
    exchanging(
        &setup,
        &client,
        &with_claim("exp", json!(1_700_000_000 - 119)),
        None,
    )
    .unwrap();
    refused_id_token(
        exchanging(
            &setup,
            &client,
            &with_claim("exp", json!(1_700_000_000 - 121)),
            None,
        ),
        "expired",
    );
    let mut without_exp = valid_id_token();
    without_exp.as_object_mut().unwrap().remove("exp");
    refused_id_token(
        exchanging(&setup, &client, &without_exp, None),
        "no \"exp\" claim",
    );
}

#[test]
fn an_id_token_that_is_not_a_signed_jwt_is_refused() {
    let setup = Setup::new();
    let client = setup.endpoints();
    refused_id_token(
        exchanging_raw(&setup, &client, "not-a-jwt"),
        "alg is not allowed",
    );
    let unsigned = format!(
        "{}.{}.",
        crate::crypto::base64url_encode(br#"{"alg":"none"}"#),
        crate::crypto::base64url_encode(valid_id_token().to_string().as_bytes())
    );
    refused_id_token(
        exchanging_raw(&setup, &client, &unsigned),
        "alg is not allowed",
    );
    refused_id_token(
        exchanging_raw(&setup, &client, &sign_with_other_key(&valid_id_token())),
        "signature did not verify",
    );
    let state = sign_in(&client, "/");
    let mut body = token("access", None);
    body["id_token"] = json!(7);
    setup.http.json(TOKEN, 200, body);
    refused_id_token(
        block_on(client.exchange_authorization_code("c", &state, &ExchangeOptions::new())),
        "not a string",
    );
}

#[test]
fn an_empty_id_token_is_refused() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let error = exchanging_raw(&setup, &client, "").unwrap_err();
    assert_eq!(error.code(), ErrorCode::Server);
    assert_eq!(error.description(), Some(ID_TOKEN_REFUSED));
}

#[test]
fn an_alg_the_metadata_does_not_list_is_refused() {
    let setup = Setup::new();
    setup.discovers(json!({
        "issuer": ISSUER,
        "authorization_endpoint": AUTHORIZE,
        "token_endpoint": TOKEN,
        "id_token_signing_alg_values_supported": ["RS256"],
    }));
    let client = setup.issuer();
    refused_id_token(
        exchanging(&setup, &client, &valid_id_token(), None),
        "alg is not allowed",
    );
}

#[test]
fn keys_are_fetched_from_the_discovered_jwks_uri() {
    let setup = Setup::new();
    setup.discovers(json!({
        "issuer": ISSUER,
        "authorization_endpoint": AUTHORIZE,
        "token_endpoint": TOKEN,
        "jwks_uri": "https://auth.example/jwks",
    }));
    let client = DirectClient::new(
        setup
            .options()
            .with_id_token_keys(Arc::new(IdTokenKeySet::new(
                Arc::clone(&setup.http) as Arc<dyn HttpClient>
            )))
            .with_issuer(ISSUER),
    )
    .unwrap();
    setup
        .http
        .json("https://auth.example/jwks", 200, test_jwks());
    exchanging(&setup, &client, &valid_id_token(), None).unwrap();
    exchanging(&setup, &client, &valid_id_token(), None).unwrap();
}

#[test]
fn an_issuer_that_publishes_no_jwks_uri_cannot_have_its_id_tokens_verified() {
    let setup = Setup::new();
    setup.discovers(metadata(ISSUER));
    let client = DirectClient::new(
        DirectClientOptions::new("app", Arc::clone(&setup.http) as Arc<dyn HttpClient>)
            .with_clock(Arc::clone(&setup.clock) as Arc<dyn Clock>)
            .with_redirect_uri(REDIRECT)
            .with_auth_request_storage(Arc::clone(&setup.requests) as Arc<dyn AuthRequestStorage>)
            .with_issuer(ISSUER),
    )
    .unwrap();
    assert!(client.verifies_id_tokens());
    let error = exchanging(&setup, &client, &valid_id_token(), None).unwrap_err();
    assert_eq!(rejection(&error).kind(), IdTokenRejectedKind::NoKeySource);
}

#[test]
fn a_token_only_client_without_keys_refuses_an_id_token() {
    let setup = Setup::new();
    let client = DirectClient::new(
        DirectClientOptions::new("app", Arc::clone(&setup.http) as Arc<dyn HttpClient>)
            .with_client_secret("s")
            .with_endpoints(AuthorizationServerEndpoints::new().with_token(TOKEN)),
    )
    .unwrap();
    assert!(!client.verifies_id_tokens());
    let mut body = token("access", None);
    body["id_token"] = json!(id_token(&valid_id_token()));
    setup.http.json(TOKEN, 200, body);
    let error = block_on(client.get_client_credentials_token(None)).unwrap_err();
    assert_eq!(rejection(&error).kind(), IdTokenRejectedKind::NoKeySource);
    setup.http.json(TOKEN, 200, token("access", None));
    block_on(client.get_client_credentials_token(None)).unwrap();
    let error = block_on(client.verify_id_token("x")).unwrap_err();
    assert_eq!(rejection(&error).kind(), IdTokenRejectedKind::NoKeySource);
}

#[test]
fn verify_id_token_checks_a_token_from_any_source() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let claims = block_on(client.verify_id_token(&id_token(&valid_id_token()))).unwrap();
    assert_eq!(claims["sub"], "user-1");
    let error =
        block_on(client.verify_id_token(&id_token(&with_claim("aud", json!("x"))))).unwrap_err();
    assert!(rejection(&error).message().contains("\"aud\""));
}

#[test]
fn the_id_token_azp_and_clock_tolerance_are_settable() {
    let setup = Setup::new();
    let client = DirectClient::new(
        setup
            .options()
            .with_expected_issuer(ISSUER)
            .with_id_token_azp(AzpPolicy::Ignore)
            .with_id_token_clock_tolerance(Duration::from_secs(600))
            .with_endpoints(full_endpoints()),
    )
    .unwrap();
    let mut claims = with_claim("azp", json!("other"));
    claims["exp"] = json!(1_700_000_000 - 500);
    block_on(client.verify_id_token(&id_token(&claims))).unwrap();
}

#[test]
fn id_token_settings_are_checked_at_construction() {
    let setup = Setup::new();
    let authorize = || AuthorizationServerEndpoints::new().with_authorization(AUTHORIZE);
    let bare = || DirectClientOptions::new("app", Arc::clone(&setup.http) as Arc<dyn HttpClient>);
    assert!(refused(bare().with_endpoints(authorize())).contains("must be verified"));
    assert!(
        refused(
            bare().with_endpoints(
                AuthorizationServerEndpoints::new()
                    .with_device_authorization("https://auth.example/device")
            )
        )
        .contains("must be verified")
    );
    assert!(
        refused(bare().with_endpoints(authorize().with_jwks("https://auth.example/jwks")))
            .contains("needs expected_issuer")
    );
    assert!(
        refused(
            bare()
                .with_id_token_keys(test_key_set())
                .with_endpoints(authorize())
        )
        .contains("needs expected_issuer")
    );
    assert!(
        refused(bare().with_issuer(ISSUER).with_expected_issuer(ISSUER))
            .contains("expected_issuer only with endpoints")
    );
    assert!(
        refused(
            bare()
                .with_endpoints(authorize().with_jwks("https://auth.example/jwks"))
                .with_expected_issuer("")
        )
        .contains("non-empty issuer")
    );
    assert!(
        refused(
            bare()
                .with_expected_issuer(ISSUER)
                .with_id_token_keys(test_key_set())
                .with_endpoints(authorize().with_jwks("https://auth.example/jwks"))
        )
        .contains("not both")
    );
    let fetching = Arc::new(IdTokenKeySet::new(
        Arc::clone(&setup.http) as Arc<dyn HttpClient>
    ));
    assert!(
        refused(
            bare()
                .with_expected_issuer(ISSUER)
                .with_id_token_keys(Arc::clone(&fetching))
                .with_endpoints(authorize())
        )
        .contains("need a jwks_uri")
    );
    let client = DirectClient::new(
        bare()
            .with_expected_issuer(ISSUER)
            .with_id_token_keys(fetching)
            .with_endpoints(authorize().with_jwks("https://auth.example/jwks")),
    )
    .unwrap();
    assert!(client.verifies_id_tokens());
    assert!(
        refused(
            bare()
                .with_expected_issuer(ISSUER)
                .with_endpoints(authorize().with_jwks("http://evil.example/jwks"))
        )
        .contains("endpoints.jwks")
    );
}

#[test]
fn a_refreshed_id_token_from_another_issuer_is_refused_even_at_the_session_origin() {
    let setup = Setup::new();
    let client = issuer_client(&setup);
    let mut body = token("access", None);
    body["id_token"] = json!(id_token(&with_claim("iss", json!("https://evil.example"))));
    setup.http.json(TOKEN, 200, body);
    refused_id_token(
        block_on(client.exchange_refresh_token(
            "r",
            &RefreshExchangeOptions::new().with_origin("https://preview.example"),
        )),
        "the expected issuer",
    );
    let mut body = token("access", None);
    body["id_token"] = json!(id_token(&with_claim("aud", json!("other"))));
    setup.http.json(TOKEN, 200, body);
    refused_id_token(
        block_on(client.exchange_refresh_token("r", &RefreshExchangeOptions::new())),
        "does not include clientId",
    );
}

#[test]
fn a_refreshed_id_token_must_keep_the_original_iss_and_sub() {
    let setup = Setup::new();
    let client = issuer_client(&setup);
    let original = id_token(&valid_id_token());
    let mut body = token("access", None);
    body["id_token"] = json!(id_token(&with_claim("sub", json!("user-2"))));
    setup.http.json(TOKEN, 200, body);
    refused_id_token(
        block_on(client.exchange_refresh_token(
            "r",
            &RefreshExchangeOptions::new().with_id_token(original.clone()),
        )),
        "original \"iss\" and \"sub\"",
    );
    let mut body = token("access", None);
    body["id_token"] = json!(id_token(&valid_id_token()));
    setup.http.json(TOKEN, 200, body);
    block_on(
        client.exchange_refresh_token("r", &RefreshExchangeOptions::new().with_id_token(original)),
    )
    .unwrap();
}

#[test]
fn a_stored_session_refresh_holds_the_new_id_token_to_the_stored_one() {
    let setup = Setup::new();
    let client = issuer_client(&setup);
    let mut bundle = TokenBundle::new("old");
    bundle.id_token = Some(SecretString::from(id_token(&valid_id_token())));
    block_on(setup.tokens.set(bundle)).unwrap();
    block_on(setup.refresh.set(SecretString::from("r"))).unwrap();
    let mut body = token("access", Some("r2"));
    body["id_token"] = json!(id_token(&with_claim("sub", json!("user-2"))));
    setup.http.json(TOKEN, 200, body);
    let error = block_on(client.refresh()).unwrap_err();
    assert!(rejection(&error).message().contains("original"));
}

#[test]
fn an_expires_in_of_zero_is_already_expired() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let expires_at = |expires_in: Value| {
        let response =
            json!({ "access_token": "at-1", "token_type": "Bearer", "expires_in": expires_in });
        let Value::Object(map) = response else {
            unreachable!()
        };
        response_to_bundle(&map, now).access_token_expires_at
    };
    assert_eq!(expires_at(json!(0)), Some(now));
    assert_eq!(
        expires_at(json!(3600)),
        Some(now + Duration::from_secs(3600))
    );
}

#[test]
fn token_responses_with_misshapen_members_are_refused() {
    for (field, value) in [
        ("expires_in", json!("soon")),
        ("expires_in", json!("3600")),
        ("expires_in", json!(-60)),
        ("expires_in", json!(3600.5)),
        ("expires_in", json!(true)),
        ("expires_in", Value::Null),
        ("expires_in", json!([])),
        ("scope", json!(["read"])),
        ("scope", Value::Null),
        ("refresh_token", json!("")),
        ("refresh_token", json!(7)),
        ("token_type", json!("mac")),
        ("token_type", json!("")),
        ("token_type", Value::Null),
        ("token_type", json!("Bearer DPoP")),
    ] {
        let mut body = Map::new();
        body.insert("access_token".into(), json!("at-1"));
        body.insert("token_type".into(), json!("Bearer"));
        body.insert(field.into(), value.clone());
        let error = assert_token_response(&body, "token endpoint").unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server, "{field} {value}");
        assert!(
            error.description().is_some_and(|text| text.contains(field)),
            "{field} {value}: {error:?}"
        );
    }
}

#[test]
fn token_types_are_matched_without_regard_to_case() {
    for kind in ["bEaReR", "dpop"] {
        let body = json!({ "access_token": "at-1", "token_type": kind });
        assert!(assert_token_response(body.as_object().unwrap(), "token endpoint").is_ok());
    }
}

fn logout_claims() -> Value {
    json!({
        "iss": ISSUER,
        "aud": "app",
        "sub": "user-1",
        "sid": "op-session",
        "iat": 1_700_000_000,
        "exp": 1_700_000_120,
        "jti": "logout-1",
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
    })
}

fn logout_refusal(client: &DirectClient, token: &str) -> String {
    let error = block_on(client.verify_logout_token(token)).unwrap_err();
    assert_eq!(error.code(), ErrorCode::Server);
    assert_eq!(error.description(), Some(LOGOUT_TOKEN_REFUSED));
    rejection(&error).message().to_owned()
}

#[test]
fn verify_logout_token_returns_the_subject_and_session_of_a_signed_logout_token() {
    let setup = Setup::new();
    let client = setup.endpoints();
    for typ in ["logout+jwt", "JWT", "application/logout+jwt"] {
        let subject =
            block_on(client.verify_logout_token(&sign_test_token_typed(typ, &logout_claims())))
                .unwrap();
        assert_eq!(
            subject,
            LogoutTokenSubject {
                sub: Some("user-1".to_owned()),
                sid: Some("op-session".into()),
            }
        );
    }
    let mut sid_only = logout_claims();
    sid_only.as_object_mut().unwrap().remove("sub");
    let subject = block_on(client.verify_logout_token(&id_token(&sid_only))).unwrap();
    assert_eq!(subject.sub, None);
    assert_eq!(
        subject.sid.as_ref().map(|sid| sid.expose_secret()),
        Some("op-session")
    );
}

#[test]
fn verify_logout_token_refuses_a_token_another_key_signed() {
    let setup = Setup::new();
    let client = setup.endpoints();
    logout_refusal(&client, &sign_with_other_key(&logout_claims()));
}

#[test]
fn verify_logout_token_refuses_another_typ() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let reason = logout_refusal(&client, &sign_test_token_typed("at+jwt", &logout_claims()));
    assert!(reason.contains("typ"), "{reason}");
}

#[test]
fn an_id_token_with_the_logout_typ_is_refused() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let error =
        block_on(client.verify_id_token(&sign_test_token_typed("logout+jwt", &valid_id_token())))
            .unwrap_err();
    assert!(rejection(&error).message().contains("typ"));
}

#[test]
fn verify_logout_token_holds_the_claims_to_back_channel_logout_section_2_6() {
    let setup = Setup::new();
    let client = setup.endpoints();
    let event = "http://schemas.openid.net/event/backchannel-logout";
    type Change = Box<dyn Fn(&mut Map<String, Value>)>;
    let cases: Vec<(&str, Change)> = vec![
        (
            "\"aud\"",
            Box::new(|claims| {
                claims.insert("aud".into(), json!("other"));
            }),
        ),
        (
            "\"iss\"",
            Box::new(|claims| {
                claims.insert("iss".into(), json!("https://other.example"));
            }),
        ),
        (
            "expired",
            Box::new(|claims| {
                claims.insert("exp".into(), json!(1_600_000_000));
            }),
        ),
        (
            "events",
            Box::new(|claims| {
                claims.remove("events");
            }),
        ),
        (
            "events",
            Box::new(|claims| {
                claims.insert("events".into(), json!({ "other": {} }));
            }),
        ),
        (
            "not an object",
            Box::new(move |claims| {
                claims.insert("events".into(), json!({ event: true }));
            }),
        ),
        (
            "nonce",
            Box::new(|claims| {
                claims.insert("nonce".into(), json!("n"));
            }),
        ),
        (
            "jti",
            Box::new(|claims| {
                claims.remove("jti");
            }),
        ),
        (
            "jti",
            Box::new(|claims| {
                claims.insert("jti".into(), json!(""));
            }),
        ),
        (
            "sub",
            Box::new(|claims| {
                claims.insert("sub".into(), json!(7));
            }),
        ),
        (
            "sid",
            Box::new(|claims| {
                claims.insert("sid".into(), json!(""));
            }),
        ),
        (
            "sid",
            Box::new(|claims| {
                claims.insert("sid".into(), json!(crate::secret::SECRET_PLACEHOLDER));
            }),
        ),
        (
            "neither",
            Box::new(|claims| {
                claims.remove("sub");
                claims.remove("sid");
            }),
        ),
    ];
    for (problem, change) in cases {
        let mut claims = logout_claims();
        change(claims.as_object_mut().unwrap());
        let reason = logout_refusal(&client, &id_token(&claims));
        assert!(reason.contains(problem), "{problem}: {reason}");
    }
}

#[test]
fn verify_logout_token_needs_a_key_source() {
    let setup = Setup::new();
    let client = DirectClient::new(
        DirectClientOptions::new("app", Arc::clone(&setup.http) as Arc<dyn HttpClient>)
            .with_client_secret("s")
            .with_endpoints(AuthorizationServerEndpoints::new().with_token(TOKEN)),
    )
    .unwrap();
    let error = block_on(client.verify_logout_token(&id_token(&logout_claims()))).unwrap_err();
    assert_eq!(rejection(&error).kind(), IdTokenRejectedKind::NoKeySource);
}

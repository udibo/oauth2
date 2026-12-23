#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking"
)]

use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use futures_executor::block_on;
use http::StatusCode;
use serde_json::json;

use super::*;
use crate::error::{ErrorCode, ServiceError};
use crate::models::{Client, TokenConfirmation};
use crate::transport::HttpError;

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestClient(String);

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = String;
}

struct Mapper {
    with_user: bool,
}

#[async_trait]
impl IntrospectionMapper<App> for Mapper {
    async fn client(&self, response: &IntrospectionResponse) -> Result<TestClient, ServiceError> {
        response
            .client_id
            .clone()
            .map(TestClient)
            .ok_or_else(|| OAuth2Error::new(ErrorCode::Server, "no client_id").into())
    }

    async fn user(&self, response: &IntrospectionResponse) -> Result<Option<String>, ServiceError> {
        if !self.with_user {
            return Ok(None);
        }
        Ok(response.sub.as_ref().map(|sub| {
            match response.extensions.get("email").and_then(Value::as_str) {
                Some(email) => format!("{sub} <{email}>"),
                None => sub.clone(),
            }
        }))
    }
}

struct ClientOnly;

#[async_trait]
impl IntrospectionMapper<App> for ClientOnly {
    async fn client(&self, _: &IntrospectionResponse) -> Result<TestClient, ServiceError> {
        Ok(TestClient("fixed".to_owned()))
    }
}

type Sent = Arc<Mutex<Vec<(http::Request<Bytes>, HttpLimits)>>>;

type Answer = Box<dyn Fn() -> Result<http::Response<Bytes>, HttpError> + Send + Sync>;

#[derive(Clone)]
struct FakeHttp {
    answer: Arc<Answer>,
    sent: Sent,
}

impl FakeHttp {
    fn answering(
        answer: impl Fn() -> Result<http::Response<Bytes>, HttpError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            answer: Arc::new(Box::new(answer)),
            sent: Arc::default(),
        }
    }

    fn json(body: Value) -> Self {
        Self::status(StatusCode::OK, body.to_string())
    }

    fn status(status: StatusCode, body: impl Into<String>) -> Self {
        let body = Bytes::from(body.into());
        Self::answering(move || {
            Ok(http::Response::builder()
                .status(status)
                .body(body.clone())
                .unwrap())
        })
    }

    fn last(&self) -> (http::Request<Bytes>, HttpLimits) {
        self.sent.lock().unwrap().last().cloned().unwrap()
    }
}

#[async_trait]
impl HttpClient for FakeHttp {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        self.sent.lock().unwrap().push((request, limits));
        (self.answer)()
    }
}

const ENDPOINT: &str = "https://auth.example.com/introspect";

fn reader(http: FakeHttp) -> IntrospectionTokenReader<App, Mapper, FakeHttp> {
    IntrospectionTokenReader::new(
        Url::parse(ENDPOINT).unwrap(),
        "my-api",
        "my-secret",
        Mapper { with_user: true },
        http,
    )
}

fn read(body: Value) -> Option<Token<App>> {
    block_on(reader(FakeHttp::json(body)).get_token("at-1")).unwrap()
}

fn active(extra: Value) -> Value {
    let mut body = json!({"active": true, "token_type": "Bearer", "client_id": "web"});
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    body
}

fn failure(http: FakeHttp) -> OAuth2Error {
    OAuth2Error::from(block_on(reader(http).get_token("at-1")).unwrap_err())
}

#[test]
fn returns_the_token_an_active_response_describes() {
    let body = active(json!({
        "sub": "user-1",
        "scope": "read write",
        "exp": 1_700_000_000,
        "email": "a@example.com",
    }));
    let token = read(body.clone()).unwrap();
    assert_eq!(token.access_token.expose_secret(), "at-1");
    assert_eq!(token.client, TestClient("web".to_owned()));
    assert_eq!(token.user.as_deref(), Some("user-1 <a@example.com>"));
    assert_eq!(token.scope, Some("read write".parse().unwrap()));
    assert_eq!(
        token.access_token_expires_at,
        Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
    );
    assert_eq!(Value::Object(token.claims.unwrap()), body);
    assert!(token.actor.is_none() && token.confirmation.is_none());
}

#[test]
fn posts_the_token_as_a_form_with_basic_client_credentials() {
    let http = FakeHttp::json(active(json!({})));
    let reader = IntrospectionTokenReader::<App, _, _>::new(
        Url::parse(ENDPOINT).unwrap(),
        "my api",
        "s:cr%t é",
        ClientOnly,
        http.clone(),
    );
    block_on(reader.get_token("a+b/c=")).unwrap().unwrap();
    let (request, limits) = http.last();
    assert_eq!(request.method(), Method::POST);
    assert_eq!(request.uri(), ENDPOINT);
    assert_eq!(request.headers()[CONTENT_TYPE], FORM_CONTENT_TYPE);
    assert_eq!(
        request.headers()[AUTHORIZATION],
        encode_basic_auth("my api", "s:cr%t é").as_str()
    );
    assert_eq!(request.body().as_ref(), b"token=a%2Bb%2Fc%3D");
    assert_eq!(
        limits,
        HttpLimits::new(
            DEFAULT_INTROSPECTION_TIMEOUT,
            DEFAULT_MAX_INTROSPECTION_RESPONSE_BYTES
        )
    );
}

#[test]
fn sends_with_the_configured_timeout_and_response_limit() {
    let http = FakeHttp::json(active(json!({})));
    let reader = reader(http.clone())
        .with_timeout(Duration::from_millis(250))
        .with_max_response_bytes(NonZeroUsize::new(1024).unwrap());
    block_on(reader.get_token("at-1")).unwrap().unwrap();
    assert_eq!(
        http.last().1,
        HttpLimits::new(Duration::from_millis(250), 1024)
    );
    assert_eq!(reader.endpoint().as_str(), ENDPOINT);
    assert!(format!("{reader:?}").contains("my-api"));
    assert!(!format!("{reader:?}").contains("my-secret"));
}

#[test]
fn has_no_user_or_scope_when_the_response_names_none() {
    let token = read(active(json!({}))).unwrap();
    assert!(token.user.is_none() && token.scope.is_none());
    assert!(token.access_token_expires_at.is_none());
    assert!(read(active(json!({"scope": ""}))).unwrap().scope.is_none());

    let reader = IntrospectionTokenReader::<App, _, _>::new(
        Url::parse(ENDPOINT).unwrap(),
        "my-api",
        "my-secret",
        ClientOnly,
        FakeHttp::json(active(json!({"sub": "user-1"}))),
    );
    let token = block_on(reader.get_token("at-1")).unwrap().unwrap();
    assert!(token.user.is_none(), "the default mapper reads no user");
    assert_eq!(token.client.id(), "fixed");
}

#[test]
fn passes_a_mapper_error_through() {
    let error = block_on(
        reader(FakeHttp::json(
            json!({"active": true, "token_type": "Bearer"}),
        ))
        .get_token("at-1"),
    )
    .map_err(OAuth2Error::from)
    .unwrap_err();
    assert_eq!(error.description(), Some("no client_id"));
}

#[test]
fn answers_a_plain_mapper_failure_as_a_hidden_server_error() {
    struct Broken;

    #[async_trait]
    impl IntrospectionMapper<App> for Broken {
        async fn client(&self, _: &IntrospectionResponse) -> Result<TestClient, ServiceError> {
            Err(std::io::Error::other("mapper-internal-marker").into())
        }
    }

    let reader = IntrospectionTokenReader::<App, _, _>::new(
        Url::parse(ENDPOINT).unwrap(),
        "my-api",
        "my-secret",
        Broken,
        FakeHttp::json(active(json!({}))),
    );
    let error = OAuth2Error::from(block_on(reader.get_token("at-1")).unwrap_err());
    assert_eq!(error.code(), ErrorCode::Server);
    assert!(
        !error
            .exposed_description()
            .contains("mapper-internal-marker")
    );
    assert!(
        !error
            .description()
            .unwrap_or_default()
            .contains("mapper-internal-marker")
    );
}

#[test]
fn refuses_a_response_that_is_not_active_true() {
    for body in [
        json!({"active": false, "token_type": "Bearer", "client_id": "web"}),
        json!({"active": "true", "token_type": "Bearer", "client_id": "web"}),
        json!({"active": 1, "token_type": "Bearer", "client_id": "web"}),
        json!({"token_type": "Bearer", "client_id": "web"}),
        json!([{"active": true}]),
        json!("active"),
    ] {
        assert!(read(body.clone()).is_none(), "{body}");
    }
}

#[test]
fn refuses_a_response_that_names_no_access_token_type() {
    for token_type in [json!(null), json!("refresh_token"), json!("mac"), json!(1)] {
        let mut body = active(json!({}));
        body["token_type"] = token_type.clone();
        assert!(read(body).is_none(), "{token_type}");
    }
    let mut body = active(json!({}));
    body.as_object_mut().unwrap().remove("token_type");
    assert!(
        read(body).is_none(),
        "a refresh token's answer names no type"
    );
}

#[test]
fn accepts_any_case_of_the_bearer_scheme() {
    assert!(read(active(json!({"token_type": "bearer"}))).is_some());
    assert!(read(active(json!({"token_type": "BEARER"}))).is_some());
}

#[test]
fn reads_a_dpop_bound_token_and_refuses_an_unbound_or_malformed_one() {
    let token = read(active(
        json!({"token_type": "DPoP", "cnf": {"jkt": "thumb"}}),
    ))
    .unwrap();
    assert_eq!(
        token.confirmation,
        Some(TokenConfirmation {
            jkt: "thumb".to_owned()
        })
    );
    assert!(read(active(json!({"token_type": "dpop", "cnf": {"jkt": "t"}}))).is_some());
    assert!(read(active(json!({"token_type": "DPoP"}))).is_none());
    assert!(read(active(json!({"token_type": "DPoP", "cnf": {"jkt": ""}}))).is_none());
    assert!(read(active(json!({"cnf": {"x5t#S256": "x"}}))).is_none());
    let bound_bearer = read(active(json!({"cnf": {"jkt": "thumb"}}))).unwrap();
    assert!(bound_bearer.confirmation.is_some());
}

#[test]
fn reads_an_act_chain_and_refuses_a_malformed_one() {
    let token = read(active(json!({
        "act": {"sub": "svc", "client_id": "api", "act": {"sub": "u", "client_id": "web"}}
    })))
    .unwrap();
    let actor = token.actor.unwrap();
    assert_eq!(actor.sub, "svc");
    assert_eq!(actor.act.unwrap().client_id, "web");
    assert!(read(active(json!({"act": {"sub": "svc"}}))).is_none());
    assert!(read(active(json!({"act": "svc"}))).is_none());
}

#[test]
fn refuses_an_exp_that_is_not_a_number() {
    assert!(read(active(json!({"exp": "1700000000"}))).is_none());
    assert!(read(active(json!({"exp": null}))).is_none());
    assert!(read(active(json!({"exp": 1e300}))).is_none());
}

#[test]
fn keeps_an_exp_of_zero_or_before_the_epoch_as_an_expiry() {
    assert_eq!(
        read(active(json!({"exp": 0})))
            .unwrap()
            .access_token_expires_at,
        Some(SystemTime::UNIX_EPOCH)
    );
    assert_eq!(
        read(active(json!({"exp": -1.5})))
            .unwrap()
            .access_token_expires_at,
        Some(SystemTime::UNIX_EPOCH - Duration::from_millis(1500))
    );
}

#[test]
fn refuses_registered_members_of_the_wrong_type() {
    assert!(read(active(json!({"scope": ["read"]}))).is_none());
    assert!(read(active(json!({"sub": 7}))).is_none());
    assert!(read(active(json!({"aud": {"x": 1}}))).is_none());
}

#[test]
fn reports_an_unreachable_or_slow_endpoint_as_temporarily_unavailable() {
    for http in [
        FakeHttp::answering(|| Err(HttpError::Timeout)),
        FakeHttp::answering(|| Err(HttpError::transport(std::io::Error::other("reset")))),
    ] {
        let error = failure(http);
        assert_eq!(error.code(), ErrorCode::TemporarilyUnavailable);
        assert_eq!(
            error.description(),
            Some("token introspection request failed")
        );
        assert!(std::error::Error::source(&error).is_some());
    }
    let error = failure(FakeHttp::status(StatusCode::SERVICE_UNAVAILABLE, ""));
    assert_eq!(error.code(), ErrorCode::TemporarilyUnavailable);
    assert_eq!(
        error.description(),
        Some("token introspection request failed (HTTP 503)")
    );
}

#[test]
fn reports_a_misconfiguration_as_server_error() {
    let cases = [
        (
            FakeHttp::status(StatusCode::UNAUTHORIZED, "{}"),
            "token introspection request failed (HTTP 401)",
        ),
        (
            FakeHttp::status(StatusCode::FOUND, ""),
            "token introspection request was redirected",
        ),
        (
            FakeHttp::status(StatusCode::OK, "<html>"),
            "token introspection response was not JSON",
        ),
        (
            FakeHttp::answering(|| Err(HttpError::ResponseTooLarge { limit: 65536 })),
            "token introspection response exceeded 65536 bytes",
        ),
        (
            FakeHttp::answering(|| {
                Err(HttpError::Refused {
                    reason: "private address".to_owned(),
                })
            }),
            "token introspection request was refused",
        ),
    ];
    for (http, description) in cases {
        let error = failure(http);
        assert_eq!(error.code(), ErrorCode::Server, "{description}");
        assert_eq!(error.description(), Some(description));
    }
}

#[test]
fn refuses_a_body_over_the_limit_from_a_client_that_ignored_it() {
    let http = FakeHttp::json(active(json!({"padding": "x".repeat(64)})));
    let reader = reader(http).with_max_response_bytes(NonZeroUsize::new(32).unwrap());
    let error = OAuth2Error::from(block_on(reader.get_token("at-1")).unwrap_err());
    assert_eq!(error.code(), ErrorCode::Server);
    assert_eq!(
        error.description(),
        Some("token introspection response exceeded 32 bytes")
    );
}

#[derive(Clone, Debug)]
struct Clocks {
    wall: Arc<Mutex<SystemTime>>,
    monotonic: Arc<Mutex<Duration>>,
}

impl Clock for Clocks {
    fn now(&self) -> SystemTime {
        *self.wall.lock().unwrap()
    }
}

impl Clocks {
    fn advance_wall(&self, by: Duration) {
        *self.wall.lock().unwrap() += by;
    }

    fn advance_monotonic(&self, by: Duration) {
        *self.monotonic.lock().unwrap() += by;
    }
}

const MINUTE: Duration = Duration::from_secs(60);
const NOW: u64 = 1_000;

struct Caching {
    reader: IntrospectionTokenReader<App, Mapper, FakeHttp>,
    clocks: Clocks,
    body: Arc<Mutex<Value>>,
    http: FakeHttp,
}

impl Caching {
    fn new(body: Value) -> Self {
        let clocks = Clocks {
            wall: Arc::new(Mutex::new(
                SystemTime::UNIX_EPOCH + Duration::from_secs(NOW),
            )),
            monotonic: Arc::default(),
        };
        let body = Arc::new(Mutex::new(body));
        let answer = Arc::clone(&body);
        let http = FakeHttp::answering(move || {
            Ok(http::Response::new(Bytes::from(
                answer.lock().unwrap().to_string(),
            )))
        });
        let mut reader = reader(http.clone())
            .with_cache_ttl(MINUTE)
            .unwrap()
            .with_clock(Arc::new(clocks.clone()));
        let monotonic = Arc::clone(&clocks.monotonic);
        reader.cache.monotonic = Arc::new(move || *monotonic.lock().unwrap());
        Self {
            reader,
            clocks,
            body,
            http,
        }
    }

    fn answer(&self, body: Value) {
        *self.body.lock().unwrap() = body;
    }

    fn accepts(&self, token: &str) -> bool {
        block_on(self.reader.get_token(token)).unwrap().is_some()
    }

    fn calls(&self) -> usize {
        self.http.sent.lock().unwrap().len()
    }
}

#[test]
fn every_request_introspects_unless_a_cache_lifetime_is_set() {
    let http = FakeHttp::json(active(json!({})));
    let plain = reader(http.clone());
    for _ in 0..2 {
        assert!(block_on(plain.get_token("a")).unwrap().is_some());
    }
    assert_eq!(http.sent.lock().unwrap().len(), 2);
}

#[test]
fn an_active_answer_is_reused_until_the_wall_clock_window_ends() {
    let api = Caching::new(active(json!({"exp": NOW + 3600})));
    assert!(api.accepts("a"));
    api.answer(json!({"active": false}));
    api.clocks.advance_wall(MINUTE - Duration::from_millis(1));
    assert!(api.accepts("a"));
    assert_eq!(api.calls(), 1);
    assert!(!api.accepts("b"));
    api.clocks.advance_wall(Duration::from_millis(1));
    assert!(!api.accepts("a"));
    assert!(!api.accepts("a"));
    assert_eq!(api.calls(), 4);
}

#[test]
fn the_window_ends_when_only_the_monotonic_clock_advances() {
    let api = Caching::new(active(json!({})));
    assert!(api.accepts("a"));
    api.clocks
        .advance_monotonic(MINUTE - Duration::from_millis(1));
    assert!(api.accepts("a"));
    assert_eq!(api.calls(), 1);
    api.clocks.advance_monotonic(Duration::from_millis(1));
    assert!(api.accepts("a"));
    assert_eq!(api.calls(), 2);
}

#[test]
fn a_wall_clock_set_back_does_not_stretch_the_window() {
    let api = Caching::new(active(json!({})));
    assert!(api.accepts("a"));
    *api.clocks.wall.lock().unwrap() -= Duration::from_secs(500);
    assert!(api.accepts("a"));
    assert_eq!(api.calls(), 1);
    api.clocks.advance_monotonic(MINUTE);
    assert!(api.accepts("a"));
    assert_eq!(api.calls(), 2);
}

#[test]
fn a_reused_answer_never_outlives_the_token() {
    let api = Caching::new(active(json!({"exp": NOW + 10})));
    assert!(api.accepts("a"));
    api.clocks.advance_wall(Duration::from_secs(9));
    assert!(api.accepts("a"));
    assert_eq!(api.calls(), 1);
    api.clocks.advance_wall(Duration::from_secs(1));
    api.accepts("a");
    api.accepts("a");
    assert_eq!(api.calls(), 3);
    api.answer(active(json!({"exp": "soon"})));
    assert!(!api.accepts("b"));
    assert!(!api.accepts("b"));
    assert_eq!(api.calls(), 5);
}

#[test]
fn the_oldest_answer_is_dropped_first() {
    let mut api = Caching::new(active(json!({})));
    api.reader = api
        .reader
        .with_cache_max_entries(NonZeroUsize::new(2).unwrap());
    for token in ["a", "b", "c", "b", "c"] {
        assert!(api.accepts(token));
    }
    assert_eq!(api.calls(), 3);
    assert!(api.accepts("a"));
    assert!(api.accepts("b"));
    assert_eq!(api.calls(), 5);
}

#[test]
fn a_cache_lifetime_is_at_most_five_minutes() {
    let longest = reader(FakeHttp::json(json!({}))).with_cache_ttl(MAX_INTROSPECTION_CACHE_TTL);
    assert!(longest.is_ok());
    let longer = MAX_INTROSPECTION_CACHE_TTL + Duration::from_nanos(1);
    let error = reader(FakeHttp::json(json!({})))
        .with_cache_ttl(longer)
        .unwrap_err();
    assert!(
        error.to_string().contains("at most five minutes"),
        "{error}"
    );
}

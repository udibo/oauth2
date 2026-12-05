//! OpenID Connect RP-Initiated Logout: the end-session endpoint.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_executor::block_on;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION, SET_COOKIE};
use http::request::Parts;
use http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::{Map, Value, json};
use udibo_oauth2::authorization::signing_keys::{RotatingSigningKeyProvider, SigningKey};
use udibo_oauth2::authorization::{
    AuthorizationServer, EndSession, EndSessionRequest, EndSessionResult,
};
use udibo_oauth2::crypto::base64url_encode;
use udibo_oauth2::error::{ErrorCode, ServiceError};
use udibo_oauth2::models::{Client, SigningAlgorithm, User};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{Resolver, async_trait};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::MemoryContext;

const ISSUER: &str = "https://auth.example.com";
const POST_LOGOUT: &str = "https://example.com/signed-out";

#[derive(Clone, Debug)]
struct TestClient {
    id: String,
    post_logout_redirect_uris: Vec<String>,
}

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn post_logout_redirect_uris(&self) -> &[String] {
        &self.post_logout_redirect_uris
    }
}

#[derive(Clone, Debug)]
struct TestUser;

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed("user-1")
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed("user-1"))
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
    type Scope = BasicScope;
}

type Context = Arc<MemoryContext<App>>;

struct Counting {
    context: Context,
    resolved: Arc<AtomicUsize>,
    fails: bool,
}

#[async_trait]
impl Resolver<App> for Counting {
    type Context = Context;

    async fn resolve(&self, _request: &Parts) -> Result<Context, ServiceError> {
        self.resolved.fetch_add(1, Ordering::SeqCst);
        if self.fails {
            return Err(std::io::Error::other("tenant lookup down").into());
        }
        Ok(self.context.clone())
    }
}

type Server = AuthorizationServer<App, Counting>;

#[derive(Debug, Clone, PartialEq)]
struct Call {
    client: Option<String>,
    subject: Option<String>,
    logout_hint: Option<String>,
}

#[derive(Clone)]
struct Hook {
    calls: Arc<Mutex<Vec<Call>>>,
    answer: fn() -> EndSessionResult,
    fails: bool,
}

#[async_trait]
impl EndSession<App> for Hook {
    async fn end_session(
        &self,
        request: &EndSessionRequest<'_, App>,
    ) -> Result<EndSessionResult, ServiceError> {
        self.calls.lock().unwrap().push(Call {
            client: request.client.as_ref().map(|client| client.id.clone()),
            subject: request.subject.clone(),
            logout_hint: request.logout_hint.clone(),
        });
        if self.fails {
            return Err(std::io::Error::other("session-store-hunter2").into());
        }
        Ok((self.answer)())
    }
}

fn clears_session() -> EndSessionResult {
    let mut headers = HeaderMap::new();
    headers.insert(SET_COOKIE, HeaderValue::from_static("session=; Max-Age=0"));
    EndSessionResult::new().with_headers(headers)
}

struct Setup {
    issuer: Option<&'static str>,
    fails: bool,
    keys: Option<Arc<RotatingSigningKeyProvider>>,
    answer: fn() -> EndSessionResult,
    hook: bool,
    hook_fails: bool,
    max_body_bytes: Option<usize>,
}

impl Default for Setup {
    fn default() -> Self {
        Self {
            issuer: Some(ISSUER),
            fails: false,
            keys: None,
            answer: clears_session,
            hook: true,
            hook_fails: false,
            max_body_bytes: None,
        }
    }
}

struct Logout {
    server: Server,
    calls: Arc<Mutex<Vec<Call>>>,
    resolved: Arc<AtomicUsize>,
    key: SigningKey,
}

fn current_key() -> SigningKey {
    SigningKey::generate(SigningAlgorithm::Es256).unwrap()
}

fn provider(current: &SigningKey, previous: &[SigningKey]) -> Arc<RotatingSigningKeyProvider> {
    Arc::new(RotatingSigningKeyProvider::new([current.clone()], previous.to_vec()).unwrap())
}

fn setup(options: Setup) -> Logout {
    let context = MemoryContext::<App>::new(options.issuer);
    context
        .clients
        .add(
            TestClient {
                id: "client-1".to_owned(),
                post_logout_redirect_uris: vec![POST_LOGOUT.to_owned()],
            },
            Some("secret"),
            None,
        )
        .unwrap();
    let resolved = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let key = current_key();
    let keys = options.keys.unwrap_or_else(|| provider(&key, &[]));
    let mut builder = AuthorizationServer::builder(Counting {
        context: Arc::new(context),
        resolved: resolved.clone(),
        fails: options.fails,
    })
    .signing_keys(keys);
    if options.hook {
        builder = builder.end_session(Hook {
            calls: calls.clone(),
            answer: options.answer,
            fails: options.hook_fails,
        });
    }
    if let Some(max_body_bytes) = options.max_body_bytes {
        builder = builder.max_body_bytes(max_body_bytes);
    }
    Logout {
        server: builder.build().unwrap(),
        calls,
        resolved,
        key,
    }
}

fn query(params: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish()
}

fn get(params: &[(&str, &str)]) -> Request {
    http::Request::builder()
        .uri(format!("{ISSUER}/end_session?{}", query(params)))
        .body(Bytes::new())
        .unwrap()
}

fn post(params: &[(&str, &str)]) -> Request {
    http::Request::builder()
        .method("POST")
        .uri(format!("{ISSUER}/end_session"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Bytes::from(query(params)))
        .unwrap()
}

fn hint(key: &SigningKey, claims: Value) -> String {
    key.sign_jwt(&claims, &Map::new()).unwrap()
}

fn this_issuers_hint(key: &SigningKey) -> String {
    hint(
        key,
        json!({"iss": ISSUER, "sub": "user-1", "aud": "client-1", "exp": 1}),
    )
}

impl Logout {
    fn send(&self, request: &Request) -> Response {
        block_on(self.server.handle_end_session_request(request))
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn subjects(&self) -> Vec<Option<String>> {
        self.calls().into_iter().map(|call| call.subject).collect()
    }
}

fn location(response: &Response) -> Option<&str> {
    response
        .headers()
        .get(LOCATION)
        .map(|value| value.to_str().unwrap())
}

#[test]
fn ends_the_session_and_redirects_to_a_registered_post_logout_redirect_uri_with_its_state() {
    let logout = setup(Setup::default());
    let response = logout.send(&get(&[
        ("client_id", "client-1"),
        ("post_logout_redirect_uri", POST_LOGOUT),
        ("state", "xyz"),
        ("logout_hint", "ada@example.com"),
    ]));
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        location(&response),
        Some("https://example.com/signed-out?state=xyz")
    );
    assert_eq!(response.headers()[SET_COOKIE], "session=; Max-Age=0");
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(
        logout.calls(),
        [Call {
            client: Some("client-1".to_owned()),
            subject: None,
            logout_hint: Some("ada@example.com".to_owned()),
        }]
    );
}

#[test]
fn redirects_without_state_or_with_an_empty_one_to_the_registered_uri_verbatim() {
    let logout = setup(Setup::default());
    for params in [
        vec![
            ("client_id", "client-1"),
            ("post_logout_redirect_uri", POST_LOGOUT),
        ],
        vec![
            ("client_id", "client-1"),
            ("post_logout_redirect_uri", POST_LOGOUT),
            ("state", ""),
        ],
    ] {
        let response = logout.send(&get(&params));
        assert_eq!(location(&response), Some(POST_LOGOUT), "{params:?}");
    }
}

#[test]
fn marks_the_redirect_fallback_and_bare_204_no_store_over_the_hooks_headers() {
    fn caching() -> EndSessionResult {
        let mut headers = HeaderMap::new();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("max-age=600"));
        headers.insert(LOCATION, HeaderValue::from_static("https://evil.example"));
        EndSessionResult::new().with_headers(headers)
    }
    fn caching_with_fallback() -> EndSessionResult {
        caching().with_fallback("/signed-out")
    }
    for (answer, params, status, target) in [
        (
            caching as fn() -> EndSessionResult,
            vec![
                ("client_id", "client-1"),
                ("post_logout_redirect_uri", POST_LOGOUT),
            ],
            StatusCode::FOUND,
            Some(POST_LOGOUT),
        ),
        (
            caching_with_fallback,
            vec![],
            StatusCode::FOUND,
            Some("/signed-out"),
        ),
        (caching, vec![], StatusCode::NO_CONTENT, None),
    ] {
        let logout = setup(Setup {
            answer,
            ..Setup::default()
        });
        let response = logout.send(&get(&params));
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(response.headers().get_all(CACHE_CONTROL).iter().count(), 1);
        assert_eq!(location(&response), target);
    }
}

#[test]
fn accepts_the_same_request_over_post() {
    let logout = setup(Setup::default());
    let response = logout.send(&post(&[
        ("client_id", "client-1"),
        ("post_logout_redirect_uri", POST_LOGOUT),
        ("state", "xyz"),
    ]));
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        location(&response),
        Some("https://example.com/signed-out?state=xyz")
    );
}

#[test]
fn refuses_a_post_body_over_max_body_bytes_before_the_hook_runs() {
    let logout = setup(Setup {
        max_body_bytes: Some(16),
        ..Setup::default()
    });
    let error = block_on(
        logout
            .server
            .try_handle_end_session_request(&post(&[("client_id", "client-1"), ("state", "x")])),
    )
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
    assert_eq!(error.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(logout.calls().is_empty());
}

#[test]
fn still_ends_the_session_when_the_redirect_is_unauthorized_and_refuses_to_send_the_browser_there()
{
    let logout = setup(Setup::default());
    for params in [
        vec![
            ("client_id", "client-1"),
            ("post_logout_redirect_uri", "https://evil.example/phish"),
        ],
        vec![
            ("client_id", "client-1"),
            (
                "post_logout_redirect_uri",
                "https://example.com/signed-out/",
            ),
        ],
        vec![
            ("client_id", "unknown"),
            ("post_logout_redirect_uri", POST_LOGOUT),
        ],
        vec![("post_logout_redirect_uri", POST_LOGOUT)],
    ] {
        let response = logout.send(&get(&params));
        assert_eq!(response.status(), StatusCode::NO_CONTENT, "{params:?}");
        assert_eq!(location(&response), None);
        assert_eq!(response.headers()[SET_COOKIE], "session=; Max-Age=0");
    }
    assert_eq!(
        logout
            .calls()
            .into_iter()
            .map(|call| call.client)
            .collect::<Vec<_>>(),
        [
            Some("client-1".to_owned()),
            Some("client-1".to_owned()),
            None,
            None
        ]
    );
}

#[test]
fn prefers_the_apps_fallback_when_the_request_named_no_authorized_redirect() {
    let logout = setup(Setup {
        answer: || clears_session().with_fallback("https://auth.example.com/signed-out"),
        ..Setup::default()
    });
    let response = logout.send(&get(&[
        ("client_id", "client-1"),
        ("post_logout_redirect_uri", "https://evil.example"),
    ]));
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        location(&response),
        Some("https://auth.example.com/signed-out")
    );
}

#[test]
fn uses_the_fallback_without_clearing_the_session_when_logout_is_refused() {
    let logout = setup(Setup {
        answer: || {
            let mut result = clears_session().with_fallback("/");
            result.refused = true;
            result
        },
        ..Setup::default()
    });
    let response = logout.send(&get(&[
        ("client_id", "client-1"),
        ("post_logout_redirect_uri", POST_LOGOUT),
    ]));
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(location(&response), Some("/"));
    assert!(response.headers().get(SET_COOKIE).is_none());
}

#[test]
fn answers_204_without_session_headers_when_a_refused_logout_has_no_fallback() {
    let logout = setup(Setup {
        answer: EndSessionResult::refused,
        ..Setup::default()
    });
    let response = logout.send(&get(&[
        ("client_id", "client-1"),
        ("post_logout_redirect_uri", POST_LOGOUT),
    ]));
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.headers().get(SET_COOKIE).is_none());
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
}

mod id_token_hint {
    use super::*;

    #[test]
    fn reads_the_subject_and_the_client_from_an_expired_hint() {
        let logout = setup(Setup::default());
        let response = logout.send(&get(&[
            ("id_token_hint", &this_issuers_hint(&logout.key)),
            ("post_logout_redirect_uri", POST_LOGOUT),
        ]));
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            logout.calls(),
            [Call {
                client: Some("client-1".to_owned()),
                subject: Some("user-1".to_owned()),
                logout_hint: None,
            }]
        );
    }

    #[test]
    fn refuses_a_client_id_that_is_not_an_audience_of_the_hint() {
        let logout = setup(Setup::default());
        let error = block_on(logout.server.try_handle_end_session_request(&get(&[
            ("id_token_hint", &this_issuers_hint(&logout.key)),
            ("client_id", "client-2"),
        ])))
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidRequest);
        assert_eq!(
            error.description(),
            Some("client_id does not match the audience of id_token_hint")
        );
        assert!(logout.calls().is_empty());
    }

    #[test]
    fn accepts_a_client_id_among_the_hints_audiences() {
        let logout = setup(Setup::default());
        let token = hint(
            &logout.key,
            json!({"iss": ISSUER, "sub": "user-1", "aud": ["other", "client-1"]}),
        );
        let response = logout.send(&get(&[
            ("id_token_hint", &token),
            ("client_id", "client-1"),
            ("post_logout_redirect_uri", POST_LOGOUT),
        ]));
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(logout.calls()[0].client.as_deref(), Some("client-1"));
    }

    #[test]
    fn ignores_a_hint_another_issuer_minted_with_the_same_key() {
        let logout = setup(Setup::default());
        let token = hint(
            &logout.key,
            json!({"iss": "https://other.example", "sub": "user-1", "aud": "client-1"}),
        );
        logout.send(&get(&[
            ("id_token_hint", &token),
            ("client_id", "client-2"),
        ]));
        assert_eq!(
            logout.calls(),
            [Call {
                client: None,
                subject: None,
                logout_hint: None,
            }]
        );
    }

    #[test]
    fn reads_no_subject_from_any_hint_when_no_issuer_resolves() {
        let logout = setup(Setup {
            issuer: None,
            ..Setup::default()
        });
        for claims in [
            json!({"sub": "user-1", "aud": "client-1"}),
            json!({"iss": ISSUER, "sub": "user-1", "aud": "client-1"}),
        ] {
            logout.send(&get(&[("id_token_hint", &hint(&logout.key, claims))]));
        }
        assert_eq!(logout.subjects(), [None, None]);
    }

    #[test]
    fn resolves_the_context_once_for_a_hinted_logout() {
        let logout = setup(Setup::default());
        let response = logout.send(&get(&[
            ("id_token_hint", &this_issuers_hint(&logout.key)),
            ("post_logout_redirect_uri", POST_LOGOUT),
        ]));
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(logout.resolved.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn resolves_no_context_for_a_logout_naming_no_client_and_no_hint() {
        let logout = setup(Setup::default());
        logout.send(&get(&[]));
        assert_eq!(logout.resolved.load(Ordering::SeqCst), 0);
        assert_eq!(logout.calls().len(), 1);
    }

    #[test]
    fn still_ends_the_session_when_resolving_the_context_fails_while_reading_a_hint() {
        let logout = setup(Setup {
            fails: true,
            ..Setup::default()
        });
        let response = logout.send(&get(&[("id_token_hint", &this_issuers_hint(&logout.key))]));
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(logout.subjects(), [None]);
    }

    #[test]
    fn answers_the_resolver_error_for_a_named_client_when_no_context_resolves() {
        let logout = setup(Setup {
            fails: true,
            ..Setup::default()
        });
        let error = block_on(
            logout
                .server
                .try_handle_end_session_request(&get(&[("client_id", "client-1")])),
        )
        .unwrap_err();
        assert_eq!(error.description(), Some("unexpected error"));
        assert!(logout.calls().is_empty());
    }

    #[test]
    fn verifies_a_hint_whose_kid_is_not_a_string_with_the_current_signing_key() {
        let logout = setup(Setup::default());
        let mut header = Map::new();
        header.insert("kid".to_owned(), Value::Null);
        let token = logout
            .key
            .sign_jwt(
                &json!({"iss": ISSUER, "sub": "user-1", "aud": "client-1"}),
                &header,
            )
            .unwrap();
        logout.send(&get(&[("id_token_hint", &token)]));
        assert_eq!(logout.subjects(), [Some("user-1".to_owned())]);
    }

    #[test]
    fn ignores_a_hint_whose_header_is_not_a_json_object() {
        let logout = setup(Setup::default());
        let valid = this_issuers_hint(&logout.key);
        let mut parts = valid.split('.').skip(1);
        let (payload, signature) = (parts.next().unwrap(), parts.next().unwrap());
        for header in [
            base64url_encode(b"[]"),
            base64url_encode(b"nope"),
            "%%".to_owned(),
        ] {
            logout.send(&get(&[(
                "id_token_hint",
                &format!("{header}.{payload}.{signature}"),
            )]));
        }
        assert_eq!(logout.subjects(), [None, None, None]);
    }

    #[test]
    fn ignores_an_access_token_presented_as_a_hint() {
        let logout = setup(Setup::default());
        let mut header = Map::new();
        header.insert("typ".to_owned(), Value::from("at+jwt"));
        let token = logout
            .key
            .sign_jwt(
                &json!({"iss": ISSUER, "sub": "user-1", "aud": "client-1"}),
                &header,
            )
            .unwrap();
        logout.send(&get(&[("id_token_hint", &token)]));
        assert_eq!(logout.subjects(), [None]);
    }

    #[test]
    fn reads_a_typ_of_jwt_in_any_case() {
        let logout = setup(Setup::default());
        let mut header = Map::new();
        header.insert("typ".to_owned(), Value::from("jWt"));
        let token = logout
            .key
            .sign_jwt(&json!({"iss": ISSUER, "sub": "user-1"}), &header)
            .unwrap();
        logout.send(&get(&[("id_token_hint", &token)]));
        assert_eq!(logout.subjects(), [Some("user-1".to_owned())]);
    }

    #[test]
    fn reads_a_hint_signed_by_a_key_rotated_out_of_signing() {
        let previous = current_key();
        let logout = setup(Setup {
            keys: Some(provider(&current_key(), std::slice::from_ref(&previous))),
            ..Setup::default()
        });
        logout.send(&get(&[("id_token_hint", &this_issuers_hint(&previous))]));
        assert_eq!(logout.subjects(), [Some("user-1".to_owned())]);
    }

    #[test]
    fn ignores_a_hint_it_cannot_verify() {
        let logout = setup(Setup::default());
        let stranger = current_key();
        let forged = this_issuers_hint(&stranger);
        let valid = this_issuers_hint(&logout.key);
        let mut tampered: Vec<&str> = valid.split('.').collect();
        let other_payload = base64url_encode(
            json!({"iss": ISSUER, "sub": "user-2", "aud": "client-1"})
                .to_string()
                .as_bytes(),
        );
        tampered[1] = &other_payload;
        for token in [forged, tampered.join(".")] {
            logout.send(&get(&[("id_token_hint", &token)]));
        }
        assert_eq!(logout.subjects(), [None, None]);
    }
}

#[test]
fn ignores_the_hint_when_the_server_has_no_signing_keys() {
    let context = MemoryContext::<App>::new(Some(ISSUER));
    let calls = Arc::new(Mutex::new(Vec::new()));
    let server = AuthorizationServer::builder(Counting {
        context: Arc::new(context),
        resolved: Arc::new(AtomicUsize::new(0)),
        fails: false,
    })
    .end_session(Hook {
        calls: calls.clone(),
        answer: clears_session,
        fails: false,
    })
    .build()
    .unwrap();
    let response = block_on(server.handle_end_session_request(&get(&[(
        "id_token_hint",
        &this_issuers_hint(&current_key()),
    )])));
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert_eq!(calls.lock().unwrap()[0].subject, None);
}

#[test]
fn is_404_and_unadvertised_until_the_app_sets_an_end_session_hook() {
    let without = setup(Setup {
        hook: false,
        ..Setup::default()
    });
    let response = without.send(&get(&[]));
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let context = Arc::new(MemoryContext::<App>::new(Some(ISSUER)));
    let metadata = |server: &Server| server.metadata(&context).unwrap();
    assert_eq!(metadata(&without.server).end_session_endpoint, None);
    let with = setup(Setup::default());
    assert_eq!(
        metadata(&with.server).end_session_endpoint.as_deref(),
        Some("https://auth.example.com/end_session")
    );
}

#[test]
fn answers_a_failing_end_session_hook_as_a_hidden_server_error_without_redirecting() {
    let logout = setup(Setup {
        hook_fails: true,
        ..Setup::default()
    });
    let response = block_on(logout.server.handle_end_session_request(&get(&[
        ("client_id", "client-1"),
        ("post_logout_redirect_uri", POST_LOGOUT),
    ])));
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!format!("{:?}", response.headers()).contains("hunter2"));
    assert!(!String::from_utf8_lossy(response.body()).contains("hunter2"));
    assert_eq!(logout.calls.lock().unwrap().len(), 1);
}

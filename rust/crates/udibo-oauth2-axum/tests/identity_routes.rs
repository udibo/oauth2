//! Ported from `typescript/src/adapters/hono/identity.test.ts`, through the
//! axum router `IdentityRoutes` builds.
//!
//! Not ported: "reads Hono's parsed copy when a middleware already consumed
//! the body" (an axum body read by an earlier layer is gone, so there is no
//! parsed copy), "rejects a maxBodyBytes that is not a positive integer"
//! (`NonZeroUsize`) and "refuses a bare false from an untyped caller"
//! (`without_csrf` takes no value). A cross-site GET answers axum's 405 for a
//! POST-only route, where Hono answers 404. A multipart body answers 415,
//! where Hono reads it.
#![cfg(feature = "identity")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::collections::HashMap;
use std::convert::Infallible;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use axum::body::Body;
use bytes::Bytes;
use http::{Method, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::models::User;
use udibo_oauth2_axum::identity::{
    IdentityPaths, IdentityRoutes, IdentityRoutesError, tokio_sleep,
};
use udibo_oauth2_identity::delivery::{DeliveryHooks, DeliveryMessage};
use udibo_oauth2_identity::error::{IdentityError, IdentityErrorCode};
use udibo_oauth2_identity::password::PasswordCredential;
use udibo_oauth2_identity::password_policy::PasswordPolicy;
use udibo_oauth2_identity::service::{
    IdentityService, IdentityUserStore, ReplaceCredentialBinding,
};
use udibo_oauth2_identity::token_flow::{MemoryTokenFlowStore, TokenFlowService};

const SESSION_HEADER: &str = "x-test-session-user";
const DEFAULT_LIMIT: usize = 64 * 1024;
const CHUNK_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestUser {
    id: String,
    email: Option<String>,
}

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }
}

/// The sign-up profile: any JSON object but one with an `invalid` field,
/// so a body the store's profile type cannot read is testable.
#[derive(Clone, Debug, PartialEq, serde::Deserialize)]
#[serde(try_from = "Map<String, Value>")]
struct TestProfile(Map<String, Value>);

impl TryFrom<Map<String, Value>> for TestProfile {
    type Error = &'static str;

    fn try_from(fields: Map<String, Value>) -> Result<Self, Self::Error> {
        if fields.contains_key("invalid") {
            return Err("invalid profile");
        }
        Ok(Self(fields))
    }
}

/// A clock the expiry test moves forward.
#[derive(Debug)]
struct ManualClock(Mutex<SystemTime>);

impl Clock for ManualClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

#[derive(Default)]
struct State {
    by_id: HashMap<String, TestUser>,
    email_to_id: HashMap<String, String>,
    creds: HashMap<String, PasswordCredential>,
    profiles: Vec<Map<String, Value>>,
    verified: Vec<(String, Option<String>)>,
    seq: u32,
}

/// The TypeScript test's in-memory store; `create_fails` makes `create`
/// answer that error instead.
#[derive(Default)]
struct Store {
    state: Mutex<State>,
    create_fails: Mutex<Option<fn() -> IdentityError>>,
}

impl Store {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }
}

#[async_trait]
impl IdentityUserStore for Store {
    type User = TestUser;
    type Profile = TestProfile;

    async fn create(
        &self,
        TestProfile(profile): TestProfile,
        credential: PasswordCredential,
    ) -> Result<TestUser, IdentityError> {
        if let Some(error) = *self.create_fails.lock().unwrap() {
            return Err(error());
        }
        let mut state = self.state();
        state.seq += 1;
        let id = format!("u{}", state.seq);
        let email = profile
            .get("email")
            .and_then(Value::as_str)
            .map(str::to_owned);
        state.profiles.push(profile);
        let user = TestUser {
            id: id.clone(),
            email: email.clone(),
        };
        state.by_id.insert(id.clone(), user.clone());
        if let Some(email) = email {
            state.email_to_id.insert(email, id.clone());
        }
        state.creds.insert(id, credential);
        Ok(user)
    }

    async fn find_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<TestUser>, IdentityError> {
        self.find_by_email(identifier).await
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<TestUser>, IdentityError> {
        let state = self.state();
        Ok(state
            .email_to_id
            .get(email)
            .and_then(|id| state.by_id.get(id))
            .cloned())
    }

    async fn email_of(&self, user: &TestUser) -> Result<Option<String>, IdentityError> {
        Ok(self
            .state()
            .by_id
            .get(&user.id)
            .and_then(|user| user.email.clone()))
    }

    async fn get_credential(
        &self,
        user_id: &str,
    ) -> Result<Option<PasswordCredential>, IdentityError> {
        Ok(self.state().creds.get(user_id).cloned())
    }

    async fn set_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<(), IdentityError> {
        self.state().creds.insert(user_id.to_owned(), credential);
        Ok(())
    }

    async fn reset_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<u64, IdentityError> {
        self.state().creds.insert(user_id.to_owned(), credential);
        Ok(0)
    }

    async fn replace_credential(
        &self,
        _user_id: &str,
        _expected: Option<&PasswordCredential>,
        _credential: PasswordCredential,
        _binding: ReplaceCredentialBinding,
    ) -> Result<bool, IdentityError> {
        Ok(false)
    }

    async fn mark_email_verified(
        &self,
        user_id: &str,
        email: Option<&str>,
    ) -> Result<(), IdentityError> {
        self.state()
            .verified
            .push((user_id.to_owned(), email.map(str::to_owned)));
        Ok(())
    }
}

type Configure = Box<dyn FnOnce(IdentityRoutes<Store>) -> IdentityRoutes<Store>>;

struct Options {
    with_auth_hook: bool,
    password_policy: Option<PasswordPolicy>,
    with_session: bool,
    configure: Configure,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            with_auth_hook: true,
            password_policy: None,
            with_session: true,
            configure: Box::new(|routes| routes),
        }
    }
}

impl Options {
    fn routes(
        mut self,
        configure: impl FnOnce(IdentityRoutes<Store>) -> IdentityRoutes<Store> + 'static,
    ) -> Self {
        self.configure = Box::new(configure);
        self
    }
}

struct App {
    router: axum::Router,
    clock: Arc<ManualClock>,
    service: Arc<IdentityService<Store>>,
    store: Arc<Store>,
    sent: Arc<Mutex<Vec<String>>>,
}

fn build(options: Options) -> App {
    let store = Arc::new(Store::default());
    let sent = Arc::new(Mutex::new(Vec::new()));
    let mut delivery = DeliveryHooks::default();
    let record = {
        let sent = Arc::clone(&sent);
        move |message: &DeliveryMessage| {
            sent.lock()
                .unwrap()
                .push(message.token.expose_secret().to_owned());
            Ok(())
        }
    };
    delivery.send_password_reset = Some(Arc::new(record.clone()));
    delivery.send_email_verification = Some(Arc::new(record));
    let clock = Arc::new(ManualClock(Mutex::new(SystemTime::now())));
    let mut builder = IdentityService::builder(Arc::clone(&store), tokio_sleep())
        .tokens(
            TokenFlowService::new(Arc::new(MemoryTokenFlowStore::new()))
                .with_clock(Arc::clone(&clock) as Arc<dyn Clock>),
        )
        .clock(Arc::clone(&clock) as Arc<dyn Clock>)
        .delivery(delivery)
        .failed_sign_in_floor(Duration::ZERO);
    if let Some(policy) = options.password_policy {
        builder = builder.password_policy(policy);
    }
    let service = Arc::new(builder.build().unwrap());
    let mut routes = IdentityRoutes::new(Arc::clone(&service));
    if options.with_auth_hook {
        routes = routes.on_authenticated(|_parts, user: TestUser, action| async move {
            Ok(json_response(
                &json!({ "action": action.as_str(), "userId": user.id }),
            ))
        });
    }
    if options.with_session {
        routes = routes.session_user_id(|parts| async move {
            Ok(parts
                .headers
                .get(SESSION_HEADER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned))
        });
    }
    let routes = (options.configure)(routes);
    let router = axum::Router::new().nest("/auth", routes.router().unwrap());
    App {
        router,
        clock,
        service,
        store,
        sent,
    }
}

struct Answer {
    status: StatusCode,
    headers: http::HeaderMap,
    body: Bytes,
}

impl Answer {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }

    fn error(&self) -> Value {
        self.json()["error"].clone()
    }
}

impl App {
    async fn send(&self, request: http::Request<Body>) -> Answer {
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Answer {
            status,
            headers,
            body,
        }
    }

    async fn post_json(&self, path: &str, body: &Value, headers: &[(&str, &str)]) -> Answer {
        self.post(path, "application/json", body.to_string(), headers)
            .await
    }

    async fn post_form(
        &self,
        path: &str,
        body: &[(&str, &str)],
        headers: &[(&str, &str)],
    ) -> Answer {
        let encoded = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(body)
            .finish();
        self.post(path, "application/x-www-form-urlencoded", encoded, headers)
            .await
    }

    async fn post(
        &self,
        path: &str,
        content_type: &str,
        body: impl Into<Body>,
        headers: &[(&str, &str)],
    ) -> Answer {
        let mut request = http::Request::builder()
            .method(Method::POST)
            .uri(format!("http://localhost{path}"))
            .header("host", "localhost")
            .header("content-type", content_type);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        self.send(request.body(body.into()).unwrap()).await
    }

    fn sent(&self) -> Vec<String> {
        self.sent.lock().unwrap().clone()
    }

    async fn sign_up(&self, email: &str) -> TestUser {
        let mut profile = Map::new();
        profile.insert("email".to_owned(), json!(email));
        self.service
            .sign_up("hunter2hunter2", TestProfile(profile))
            .await
            .unwrap()
    }

    async fn verification_token(&self, user: &TestUser) -> String {
        self.service
            .request_email_verification(&user.id, user.email.as_deref().unwrap())
            .await
            .unwrap();
        self.sent().last().unwrap().clone()
    }

    fn verified(&self) -> Vec<(String, Option<String>)> {
        self.store.state().verified.clone()
    }

    fn profiles(&self) -> Vec<Map<String, Value>> {
        self.store.state().profiles.clone()
    }
}

fn json_response(value: &Value) -> axum::response::Response {
    http::Response::builder()
        .header("content-type", "application/json")
        .body(Body::from(value.to_string()))
        .unwrap()
}

fn session(user: &TestUser) -> [(&'static str, &str); 1] {
    [(SESSION_HEADER, user.id.as_str())]
}

#[tokio::test]
async fn signup_then_signin_verifies() {
    let app = build(Options::default());
    let signup = app
        .post_json(
            "/auth/signup",
            &json!({ "password": "hunter2hunter2", "email": "a@b.co" }),
            &[],
        )
        .await;
    assert_eq!(signup.status, StatusCode::OK);
    assert_eq!(signup.json()["action"], "signUp");

    let ok = app
        .post_json(
            "/auth/signin",
            &json!({ "identifier": "a@b.co", "password": "hunter2hunter2" }),
            &[],
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.json()["action"], "signIn");

    let bad = app
        .post_json(
            "/auth/signin",
            &json!({ "identifier": "a@b.co", "password": "wrong" }),
            &[],
        )
        .await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad.error(), "invalid_credentials");
}

#[tokio::test]
async fn password_reset_request_is_always_ok_and_reset_consumes_the_token() {
    let app = build(Options::default());
    app.post_json(
        "/auth/signup",
        &json!({ "password": "oldpassword1", "email": "a@b.co" }),
        &[],
    )
    .await;

    let unknown = app
        .post_json(
            "/auth/password/reset-request",
            &json!({ "email": "ghost@b.co" }),
            &[],
        )
        .await;
    assert_eq!(unknown.status, StatusCode::OK);
    assert_eq!(unknown.json(), json!({ "ok": true }));
    assert!(app.sent().is_empty());

    let known = app
        .post_json(
            "/auth/password/reset-request",
            &json!({ "email": "a@b.co" }),
            &[],
        )
        .await;
    assert_eq!(known.status, StatusCode::OK);
    assert_eq!(app.sent().len(), 1);

    let token = app.sent()[0].clone();
    let reset = app
        .post_json(
            "/auth/password/reset",
            &json!({ "token": token, "password": "newpassword1" }),
            &[],
        )
        .await;
    assert_eq!(reset.status, StatusCode::OK);

    let ok = app
        .post_json(
            "/auth/signin",
            &json!({ "identifier": "a@b.co", "password": "newpassword1" }),
            &[],
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK);

    let replay = app
        .post_json(
            "/auth/password/reset",
            &json!({ "token": token, "password": "again12345" }),
            &[],
        )
        .await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
    assert_eq!(replay.error(), "invalid_token");
}

#[tokio::test]
async fn email_verify_consumes_a_valid_token_and_rejects_a_bad_one() {
    let app = build(Options::default());
    let user = app.sign_up("a@b.co").await;
    let token = app.verification_token(&user).await;

    let ok = app
        .post_json(
            "/auth/email/verify",
            &json!({ "token": token }),
            &session(&user),
        )
        .await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.json()["userId"], user.id.as_str());

    let bad = app
        .post_json(
            "/auth/email/verify",
            &json!({ "token": "nope" }),
            &session(&user),
        )
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad.error(), "token_invalid");
}

#[tokio::test]
async fn email_verify_asks_a_request_with_no_session_to_sign_in_keeping_the_token() {
    let app = build(Options::default());
    let user = app.sign_up("a@b.co").await;
    let token = app.verification_token(&user).await;

    for _ in 0..2 {
        let answer = app
            .post_json("/auth/email/verify", &json!({ "token": token }), &[])
            .await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
        assert_eq!(answer.json(), json!({ "error": "sign_in_required" }));
    }
    assert!(app.verified().is_empty());

    let ok = app
        .post_json(
            "/auth/email/verify",
            &json!({ "token": token }),
            &session(&user),
        )
        .await;
    assert_eq!(ok.json(), json!({ "ok": true, "userId": user.id }));
    assert_eq!(
        app.verified(),
        [(user.id.clone(), Some("a@b.co".to_owned()))]
    );
}

#[tokio::test]
async fn email_verify_refuses_another_accounts_session_keeping_the_token() {
    let app = build(Options::default());
    let owner = app.sign_up("a@b.co").await;
    let other = app.sign_up("other@b.co").await;
    let token = app.verification_token(&owner).await;

    let refused = app
        .post_json(
            "/auth/email/verify",
            &json!({ "token": token }),
            &session(&other),
        )
        .await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    assert_eq!(refused.json(), json!({ "error": "wrong_account" }));
    assert!(app.verified().is_empty());

    let ok = app
        .post_json(
            "/auth/email/verify",
            &json!({ "token": token }),
            &session(&owner),
        )
        .await;
    assert_eq!(ok.json(), json!({ "ok": true, "userId": owner.id }));
    assert_eq!(
        app.verified(),
        [(owner.id.clone(), Some("a@b.co".to_owned()))]
    );
}

#[tokio::test]
async fn email_verify_awaits_an_async_session_lookup() {
    let app = build(
        Options {
            with_session: false,
            ..Options::default()
        }
        .routes(|routes| {
            routes.session_user_id(|parts| async move {
                tokio::task::yield_now().await;
                Ok(parts
                    .headers
                    .get(SESSION_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned))
            })
        }),
    );
    let user = app.sign_up("a@b.co").await;
    let token = app.verification_token(&user).await;

    let answer = app
        .post_json(
            "/auth/email/verify",
            &json!({ "token": token }),
            &session(&user),
        )
        .await;
    assert_eq!(answer.json(), json!({ "ok": true, "userId": user.id }));
}

#[tokio::test]
async fn hands_the_store_the_address_the_verification_token_was_issued_for() {
    let app = build(Options::default());
    let user = app.sign_up("a@b.co").await;
    let token = app.verification_token(&user).await;

    let answer = app
        .post_json(
            "/auth/email/verify",
            &json!({ "token": token }),
            &session(&user),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        app.verified(),
        [(user.id.clone(), Some("a@b.co".to_owned()))]
    );
}

#[tokio::test]
async fn accepts_form_encoded_bodies_too() {
    let app = build(Options::default());
    let answer = app
        .post_form(
            "/auth/signup",
            &[("password", "hunter2hunter2"), ("email", "f@b.co")],
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        app.profiles()[0],
        json!({ "email": "f@b.co" }).as_object().unwrap().clone()
    );
}

#[tokio::test]
async fn maps_an_identity_error_to_the_stable_error_code_response() {
    let reported = Arc::new(AtomicUsize::new(0));
    let app = build(Options::default().routes({
        let reported = Arc::clone(&reported);
        move |routes| {
            routes.on_error(move |_| {
                reported.fetch_add(1, Ordering::SeqCst);
            })
        }
    }));
    *app.store.create_fails.lock().unwrap() =
        Some(|| IdentityError::new(IdentityErrorCode::IdentifierTaken));
    let answer = app
        .post_json(
            "/auth/signup",
            &json!({ "password": "hunter2hunter2", "email": "dupe@b.co" }),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert_eq!(answer.error(), "identifier_taken");
    assert_eq!(
        reported.load(Ordering::SeqCst),
        0,
        "only failures with no code are reported"
    );
}

#[tokio::test]
async fn answers_a_retry_after_in_whole_seconds_rounded_up() {
    let app = build(Options::default());
    *app.store.create_fails.lock().unwrap() = Some(|| {
        IdentityError::new(IdentityErrorCode::RateLimited)
            .with_retry_after(Duration::from_millis(1_500))
    });
    let answer = app
        .post_json(
            "/auth/signup",
            &json!({ "password": "hunter2hunter2", "email": "slow@b.co" }),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(answer.error(), "rate_limited");
    assert_eq!(answer.headers["retry-after"], "2");
}

#[tokio::test]
async fn reports_a_failure_with_no_code_and_answers_server_error_without_its_message() {
    let reported = Arc::new(Mutex::new(Vec::new()));
    let app = build(Options::default().routes({
        let reported = Arc::clone(&reported);
        move |routes| {
            routes.on_error(move |error| {
                reported.lock().unwrap().push(error.to_string());
            })
        }
    }));
    *app.store.create_fails.lock().unwrap() =
        Some(|| IdentityError::unexpected("database down").with_message("database down"));
    let answer = app
        .post_json(
            "/auth/signup",
            &json!({ "password": "hunter2hunter2", "email": "x@b.co" }),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(answer.json(), json!({ "error": "server_error" }));
    assert_eq!(*reported.lock().unwrap(), ["database down"]);
}

#[tokio::test]
async fn answers_an_identity_error_from_the_on_authenticated_hook() {
    let app = build(
        Options {
            with_auth_hook: false,
            ..Options::default()
        }
        .routes(|routes| {
            routes.on_authenticated(|_parts, _user, _action| async move {
                Err(IdentityError::new(IdentityErrorCode::EmailNotVerified))
            })
        }),
    );
    let answer = app
        .post_json(
            "/auth/signup",
            &json!({ "password": "hunter2hunter2", "email": "h@b.co" }),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.error(), "email_not_verified");
}

#[tokio::test]
async fn coerces_a_numeric_json_password_so_the_length_policy_applies_to_it() {
    let app = build(Options {
        password_policy: Some(PasswordPolicy::new()),
        ..Options::default()
    });
    let answer = app
        .post_json(
            "/auth/signup",
            &json!({ "password": 12345, "email": "n@b.co" }),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer.error(), "weak_password");

    let signin = app
        .post_json(
            "/auth/signin",
            &json!({ "identifier": "n@b.co", "password": "12345" }),
            &[],
        )
        .await;
    assert_eq!(signin.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn hands_the_policy_the_same_string_the_credential_is_hashed_from() {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let policy = PasswordPolicy::new().with_validator({
        let seen = Arc::clone(&seen);
        move |password: &str| {
            seen.lock().unwrap().push(password.to_owned());
            None
        }
    });
    let app = build(Options {
        password_policy: Some(policy),
        ..Options::default()
    });
    let answer = app
        .post_json(
            "/auth/signup",
            &json!({ "password": { "length": 12 }, "email": "o@b.co" }),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);

    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen, ["[object Object]"]);

    let signin = app
        .post_json(
            "/auth/signin",
            &json!({ "identifier": "o@b.co", "password": seen[0] }),
            &[],
        )
        .await;
    assert_eq!(signin.status, StatusCode::OK);
}

#[tokio::test]
async fn rejects_an_array_password_by_its_coerced_length_before_it_reaches_the_hash() {
    let app = build(
        Options {
            password_policy: Some(PasswordPolicy::new()),
            ..Options::default()
        }
        .routes(|routes| routes.max_body_bytes(NonZeroUsize::new(2 * 1024 * 1024).unwrap())),
    );
    let password: Vec<String> = (0..10).map(|_| "a".repeat(100_000)).collect();
    let answer = app
        .post_json(
            "/auth/signup",
            &json!({ "password": password, "email": "arr@b.co" }),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer.error(), "weak_password");

    let signin = app
        .post_json(
            "/auth/signin",
            &json!({ "identifier": "arr@b.co", "password": "whatever" }),
            &[],
        )
        .await;
    assert_eq!(signin.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn leaves_profile_fields_at_their_json_types_instead_of_flattening_them() {
    let app = build(Options::default());
    let answer = app
        .post_json(
            "/auth/signup",
            &json!({
                "password": "hunter2hunter2",
                "email": "p@b.co",
                "emailVerified": false,
                "age": 41,
                "nickname": null,
                "address": { "city": "Portland" },
                "tags": ["a", "b"],
            }),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        Value::Object(app.profiles()[0].clone()),
        json!({
            "email": "p@b.co",
            "emailVerified": false,
            "age": 41,
            "nickname": null,
            "address": { "city": "Portland" },
            "tags": ["a", "b"],
        })
    );
}

#[tokio::test]
async fn ignores_a_json_body_that_is_not_an_object() {
    let app = build(Options::default());
    for body in [
        json!(["password"]),
        json!("password"),
        json!(42),
        Value::Null,
    ] {
        let answer = app.post_json("/auth/signup", &body, &[]).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(answer.error(), "invalid_request");
    }
    let unparsable = app
        .post(
            "/auth/signup",
            "application/json",
            Body::from("{\"password\":"),
            &[],
        )
        .await;
    assert_eq!(unparsable.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn reads_no_fields_from_a_body_neither_json_nor_form() {
    let app = build(Options::default());
    let answer = app
        .post(
            "/auth/signup",
            "text/plain",
            Body::from("password=hunter2hunter2"),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.error(), "invalid_request");
}

#[tokio::test]
async fn rounds_a_retry_after_up_from_its_exact_duration() {
    let app = build(Options::default());
    *app.store.create_fails.lock().unwrap() = Some(|| {
        IdentityError::new(IdentityErrorCode::RateLimited)
            .with_retry_after(Duration::from_nanos(1_000_500_000))
    });
    let answer = app
        .post_json(
            "/auth/signup",
            &json!({ "password": "hunter2hunter2", "email": "slow@b.co" }),
            &[],
        )
        .await;
    assert_eq!(answer.headers["retry-after"], "2");
}

#[tokio::test]
async fn email_verify_answers_an_expired_token_as_token_expired() {
    let app = build(Options::default());
    let user = app.sign_up("a@b.co").await;
    let token = app.verification_token(&user).await;
    *app.clock.0.lock().unwrap() += Duration::from_secs(25 * 60 * 60);

    let answer = app
        .post_json(
            "/auth/email/verify",
            &json!({ "token": token }),
            &session(&user),
        )
        .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.json(), json!({ "error": "token_expired" }));
    assert!(app.verified().is_empty());
}

#[tokio::test]
async fn coerces_a_json_email_and_identifier_to_the_string_javascript_makes_of_them() {
    let app = build(Options::default());
    let answer = app
        .post_json(
            "/auth/signup",
            &json!({ "password": "hunter2hunter2", "email": 0.000001 }),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(app.profiles()[0]["email"], "0.000001");

    let signin = app
        .post_json(
            "/auth/signin",
            &json!({ "identifier": 0.000001, "password": "hunter2hunter2" }),
            &[],
        )
        .await;
    assert_eq!(signin.status, StatusCode::OK);
}

#[tokio::test]
async fn reads_a_null_field_as_empty_not_as_the_word_null() {
    let app = build(Options::default());
    app.sign_up("null").await;
    let answer = app
        .post_json(
            "/auth/password/reset-request",
            &json!({ "email": null }),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert!(app.sent().is_empty());

    let named = app
        .post_json(
            "/auth/password/reset-request",
            &json!({ "email": "null" }),
            &[],
        )
        .await;
    assert_eq!(named.status, StatusCode::OK);
    assert_eq!(app.sent().len(), 1);
}

#[tokio::test]
async fn refuses_an_empty_or_missing_password_before_the_policy() {
    let app = build(Options::default());
    for password in [json!(""), Value::Null] {
        let answer = app
            .post_json(
                "/auth/signup",
                &json!({ "password": password, "email": "e@b.co" }),
                &[],
            )
            .await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{password}");
        assert_eq!(answer.error(), "invalid_request");
    }
    assert!(app.profiles().is_empty());
}

#[tokio::test]
async fn refuses_a_profile_the_store_type_cannot_read() {
    let app = build(Options::default());
    let answer = app
        .post_json(
            "/auth/signup",
            &json!({ "password": "hunter2hunter2", "email": "i@b.co", "invalid": true }),
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.error(), "invalid_request");
    assert!(app.profiles().is_empty());
}

#[tokio::test]
async fn reads_json_with_a_byte_order_mark_or_an_invalid_byte_as_javascript_does() {
    let app = build(Options::default());
    let mut with_bom = b"\xEF\xBB\xBF".to_vec();
    with_bom.extend_from_slice(br#"{"password":"hunter2hunter2","email":"bom@b.co"}"#);
    let answer = app
        .post("/auth/signup", "application/json", with_bom, &[])
        .await;
    assert_eq!(answer.status, StatusCode::OK);

    let mut invalid = br#"{"password":"hunter2hunter2","email":"bad@b.co","bio":""#.to_vec();
    invalid.extend_from_slice(b"\xFF\"}");
    let answer = app
        .post("/auth/signup", "application/json", invalid, &[])
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(app.profiles()[1]["bio"], "\u{FFFD}");
}

#[tokio::test]
async fn matches_the_content_type_case_insensitively() {
    let app = build(Options::default());
    let answer = app
        .post(
            "/auth/signup",
            "Application/X-WWW-Form-Urlencoded",
            "password=hunter2hunter2&email=case%40b.co",
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn refuses_a_multipart_body_instead_of_reading_it_as_empty() {
    let app = build(Options::default());
    let body = "--x\r\nContent-Disposition: form-data; name=\"email\"\r\n\r\na@b.co\r\n--x--\r\n";
    let answer = app
        .post(
            "/auth/password/reset-request",
            "multipart/form-data; boundary=x",
            body,
            &[],
        )
        .await;
    assert_eq!(answer.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(answer.error(), "invalid_request");
}

#[tokio::test]
async fn does_not_mount_signup_or_signin_without_an_on_authenticated_hook() {
    let app = build(Options {
        with_auth_hook: false,
        ..Options::default()
    });
    let signup = app
        .post_json("/auth/signup", &json!({ "password": "x" }), &[])
        .await;
    assert_eq!(signup.status, StatusCode::NOT_FOUND);
    let signin = app
        .post_json("/auth/signin", &json!({ "identifier": "a" }), &[])
        .await;
    assert_eq!(signin.status, StatusCode::NOT_FOUND);
    let reset = app
        .post_json(
            "/auth/password/reset-request",
            &json!({ "email": "x@y.co" }),
            &[],
        )
        .await;
    assert_eq!(reset.status, StatusCode::OK);
}

#[tokio::test]
async fn does_not_mount_email_verify_without_a_session_user_id_reader() {
    let app = build(Options {
        with_session: false,
        ..Options::default()
    });
    let user = app.sign_up("a@b.co").await;
    let token = app.verification_token(&user).await;

    let answer = app
        .post_json("/auth/email/verify", &json!({ "token": token }), &[])
        .await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert!(app.verified().is_empty());
}

#[tokio::test]
async fn mounts_routes_at_the_paths_given() {
    let mut paths = IdentityPaths::default();
    paths.sign_up = "/register".to_owned();
    let app = build(Options::default().routes(move |routes| routes.paths(paths)));
    let moved = app
        .post_json(
            "/auth/register",
            &json!({ "password": "hunter2hunter2", "email": "r@b.co" }),
            &[],
        )
        .await;
    assert_eq!(moved.status, StatusCode::OK);
    let old = app
        .post_json(
            "/auth/signup",
            &json!({ "password": "hunter2hunter2", "email": "s@b.co" }),
            &[],
        )
        .await;
    assert_eq!(old.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn refuses_paths_axum_cannot_route_instead_of_panicking() {
    let app = build(Options::default());
    let routes = || IdentityRoutes::new(Arc::clone(&app.service));
    for bad in ["signup", "", "/sign/{id}", "/sign/*rest", "/sign/:id"] {
        let mut paths = IdentityPaths::default();
        paths.reset_password = bad.to_owned();
        assert_eq!(
            routes().paths(paths).router::<()>().unwrap_err(),
            IdentityRoutesError::InvalidPath(bad.to_owned()),
        );
    }
    let mut paths = IdentityPaths::default();
    paths.reset_password = paths.request_password_reset.clone();
    assert_eq!(
        routes().paths(paths).router::<()>().unwrap_err(),
        IdentityRoutesError::DuplicatePath("/password/reset-request".to_owned()),
    );

    let mut unmounted = IdentityPaths::default();
    unmounted.sign_up = "/password/reset".to_owned();
    assert!(routes().paths(unmounted).router::<()>().is_ok());
}

#[tokio::test]
async fn refuses_a_target_that_names_another_host() {
    let app = build(Options::default());
    let answer = app
        .send(
            http::Request::builder()
                .method(Method::POST)
                .uri("http://evil.example/auth/password/reset-request")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"email":"a@b.co"}"#))
                .unwrap(),
        )
        .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
}

mod cross_site_protection {
    use super::*;

    const CREDENTIALS: [(&str, &str); 2] = [("password", "hunter2hunter2"), ("email", "c@b.co")];

    fn credentials() -> Value {
        json!({ "password": "hunter2hunter2", "email": "c@b.co" })
    }

    #[tokio::test]
    async fn refuses_a_form_post_the_browser_reports_as_cross_site() {
        let app = build(Options::default());
        let answer = app
            .post_form(
                "/auth/signup",
                &CREDENTIALS,
                &[
                    ("origin", "https://evil.example"),
                    ("sec-fetch-site", "cross-site"),
                ],
            )
            .await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
        assert_eq!(answer.error(), "forbidden_origin");
        assert!(app.profiles().is_empty());
    }

    #[tokio::test]
    async fn refuses_a_request_from_a_sibling_site_of_the_same_registrable_domain() {
        let app = build(Options::default());
        let answer = app
            .post_json(
                "/auth/signin",
                &credentials(),
                &[
                    ("origin", "https://other.localhost"),
                    ("sec-fetch-site", "same-site"),
                ],
            )
            .await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
        assert_eq!(answer.error(), "forbidden_origin");
    }

    #[tokio::test]
    async fn accepts_a_request_the_browser_reports_as_same_origin() {
        let app = build(Options::default());
        let answer = app
            .post_form(
                "/auth/signup",
                &CREDENTIALS,
                &[
                    ("origin", "http://localhost"),
                    ("sec-fetch-site", "same-origin"),
                ],
            )
            .await;
        assert_eq!(answer.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn accepts_a_directly_navigated_request_which_carries_no_other_site() {
        let app = build(Options::default());
        let answer = app
            .post_form(
                "/auth/password/reset-request",
                &[("email", "c@b.co")],
                &[("sec-fetch-site", "none")],
            )
            .await;
        assert_eq!(answer.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn accepts_a_caller_that_sends_neither_header_since_forgery_needs_a_browser() {
        let app = build(Options::default());
        let answer = app.post_json("/auth/signup", &credentials(), &[]).await;
        assert_eq!(answer.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn falls_back_to_the_origin_host_allowing_an_https_page_in_front_of_http_routes() {
        let app = build(Options::default());
        let refused = app
            .post_form(
                "/auth/signup",
                &CREDENTIALS,
                &[("origin", "https://evil.example")],
            )
            .await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.error(), "forbidden_origin");

        let accepted = app
            .post_form(
                "/auth/signup",
                &CREDENTIALS,
                &[("origin", "https://localhost")],
            )
            .await;
        assert_eq!(accepted.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn reads_the_routes_origin_from_the_host_header_for_an_origin_form_target() {
        let app = build(Options::default());
        let post = |origin: &'static str| {
            http::Request::builder()
                .method(Method::POST)
                .uri("/auth/password/reset-request")
                .header("host", "localhost:8080")
                .header("content-type", "application/json")
                .header("origin", origin)
                .body(Body::from(r#"{"email":"c@b.co"}"#))
                .unwrap()
        };
        assert_eq!(
            app.send(post("http://localhost:8080")).await.status,
            StatusCode::OK
        );
        assert_eq!(
            app.send(post("http://localhost")).await.status,
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn refuses_an_http_origin_for_routes_served_over_https() {
        let app = build(Options::default());
        let post = |origin: &'static str| {
            let body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(CREDENTIALS)
                .finish();
            http::Request::builder()
                .method(Method::POST)
                .uri("https://localhost/auth/signup")
                .header("host", "localhost")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("origin", origin)
                .body(Body::from(body))
                .unwrap()
        };
        let refused = app.send(post("http://localhost")).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.error(), "forbidden_origin");

        let accepted = app.send(post("https://localhost")).await;
        assert_eq!(accepted.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn accepts_an_allow_listed_origin_from_a_browser_that_sends_no_sec_fetch_site() {
        let app = build(
            Options::default().routes(|routes| routes.allowed_origins(["https://app.example"])),
        );
        let answer = app
            .post_form(
                "/auth/signup",
                &CREDENTIALS,
                &[("origin", "https://app.example")],
            )
            .await;
        assert_eq!(answer.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn refuses_an_http_origin_for_origin_form_requests_once_told_the_routes_are_https() {
        let post = |origin: &'static str| {
            http::Request::builder()
                .method(Method::POST)
                .uri("/auth/password/reset-request")
                .header("host", "localhost")
                .header("content-type", "application/json")
                .header("origin", origin)
                .body(Body::from(r#"{"email":"c@b.co"}"#))
                .unwrap()
        };
        let plain = build(Options::default());
        assert_eq!(
            plain.send(post("http://localhost")).await.status,
            StatusCode::OK
        );

        let https = build(Options::default().routes(IdentityRoutes::https));
        let refused = https.send(post("http://localhost")).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN);
        assert_eq!(refused.error(), "forbidden_origin");
        assert_eq!(
            https.send(post("https://localhost")).await.status,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn refuses_an_opaque_origin() {
        let app = build(Options::default());
        let answer = app
            .post_form("/auth/signup", &CREDENTIALS, &[("origin", "null")])
            .await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn accepts_an_origin_the_caller_allow_listed() {
        let app = build(
            Options::default().routes(|routes| routes.allowed_origins(["https://app.example"])),
        );
        let answer = app
            .post_form(
                "/auth/signup",
                &CREDENTIALS,
                &[
                    ("origin", "https://app.example"),
                    ("sec-fetch-site", "cross-site"),
                ],
            )
            .await;
        assert_eq!(answer.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn mounts_no_guard_at_all_when_csrf_is_disabled() {
        let app = build(Options::default().routes(IdentityRoutes::without_csrf));
        let answer = app
            .post_form(
                "/auth/signup",
                &CREDENTIALS,
                &[
                    ("origin", "https://evil.example"),
                    ("sec-fetch-site", "cross-site"),
                ],
            )
            .await;
        assert_eq!(answer.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn leaves_safe_methods_to_the_router() {
        let app = build(Options::default());
        let answer = app
            .send(
                http::Request::builder()
                    .uri("http://localhost/auth/signup")
                    .header("host", "localhost")
                    .header("sec-fetch-site", "cross-site")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED);
    }
}

mod body_limit {
    use super::*;

    /// A chunked body of `body` that counts the bytes its reader pulls.
    fn counting_stream(body: String) -> (Body, Arc<AtomicUsize>) {
        let pulled = Arc::new(AtomicUsize::new(0));
        let bytes = Bytes::from(body);
        let counter = Arc::clone(&pulled);
        let stream = futures_util::stream::unfold(0usize, move |offset| {
            let bytes = bytes.clone();
            let counter = Arc::clone(&counter);
            async move {
                if offset >= bytes.len() {
                    return None;
                }
                let end = (offset + CHUNK_BYTES).min(bytes.len());
                counter.fetch_add(end - offset, Ordering::SeqCst);
                Some((Ok::<_, Infallible>(bytes.slice(offset..end)), end))
            }
        });
        (Body::from_stream(stream), pulled)
    }

    /// A sign-up JSON body of exactly `bytes` bytes, padded in a profile
    /// field.
    fn padded_sign_up(bytes: usize) -> String {
        let head = r#"{"password":"hunter2hunter2","email":"pad@b.co","bio":""#;
        let tail = r#""}"#;
        format!(
            "{head}{}{tail}",
            "a".repeat(bytes - head.len() - tail.len())
        )
    }

    #[tokio::test]
    async fn stops_reading_an_anonymous_body_at_the_limit_and_answers_413_without_calling_the_service()
     {
        for route in [
            "/auth/signup",
            "/auth/signin",
            "/auth/password/reset-request",
            "/auth/password/reset",
            "/auth/email/verify",
        ] {
            let app = build(Options::default());
            let (body, pulled) = counting_stream(format!(
                "email=a%40b.co&password=hunter2hunter2&pad={}",
                "a".repeat(1024 * 1024)
            ));
            let answer = app
                .post(route, "application/x-www-form-urlencoded", body, &[])
                .await;
            assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE, "{route}");
            assert_eq!(answer.json(), json!({ "error": "invalid_request" }));
            let pulled = pulled.load(Ordering::SeqCst);
            assert!(
                pulled <= DEFAULT_LIMIT + CHUNK_BYTES,
                "{route} read {pulled} bytes past a {DEFAULT_LIMIT}-byte limit"
            );
            assert!(app.profiles().is_empty());
            assert!(app.sent().is_empty());
        }
    }

    #[tokio::test]
    async fn refuses_a_declared_content_length_over_the_limit_without_reading_the_body() {
        let app = build(Options::default());
        let (body, pulled) = counting_stream(padded_sign_up(DEFAULT_LIMIT * 4));
        let answer = app
            .post(
                "/auth/signup",
                "application/json",
                body,
                &[("content-length", &(DEFAULT_LIMIT * 4).to_string())],
            )
            .await;
        assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(pulled.load(Ordering::SeqCst), 0);
        assert!(app.profiles().is_empty());
    }

    #[tokio::test]
    async fn signs_up_with_a_body_of_exactly_the_default_64_kib_limit() {
        let app = build(Options::default());
        let answer = app
            .post(
                "/auth/signup",
                "application/json",
                Body::from(padded_sign_up(DEFAULT_LIMIT)),
                &[],
            )
            .await;
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(app.profiles().len(), 1);
    }

    #[tokio::test]
    async fn refuses_a_body_one_byte_over_a_configured_max_body_bytes() {
        let app = build(
            Options::default()
                .routes(|routes| routes.max_body_bytes(NonZeroUsize::new(1024).unwrap())),
        );
        let at_limit = app
            .post(
                "/auth/signup",
                "application/json",
                Body::from(padded_sign_up(1024)),
                &[],
            )
            .await;
        assert_eq!(at_limit.status, StatusCode::OK);

        let over = app
            .post(
                "/auth/signup",
                "application/json",
                Body::from(padded_sign_up(1025)),
                &[],
            )
            .await;
        assert_eq!(over.status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(app.profiles().len(), 1);
    }
}

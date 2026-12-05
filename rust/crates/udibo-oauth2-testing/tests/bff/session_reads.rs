//! `describe("session-sharing mode")`, `describe("session probe")` and
//! `describe("readSession")`. `read_session` answers a typed
//! [`SessionRead`] rather than a response, so the cases compare its fields,
//! and "sets no caching policy" holds by its type: it carries `Set-Cookie`
//! values and no other header.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http::StatusCode;
use http::header::SET_COOKIE;
use serde_json::{Map, Value, json};
use udibo_oauth2::bff::{
    Bff, BffCookieOptions, CookieOptions, MemorySessionStore, ResolveUser, SessionData,
    SessionMode, SessionRead, SessionStore,
};
use udibo_oauth2::client::{TokenBundle, UserInfoClaims};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::services::async_trait;
use udibo_oauth2_testing::bff::{TestSession, create_test_session};

use crate::{App, Fixture, Req, SESSION, cookie_value, fixture, fixture_with, json, run};

fn app_cookie() -> BffCookieOptions {
    BffCookieOptions {
        cookie: CookieOptions {
            name: Some("session_id".to_owned()),
            secure: Some(false),
            ..CookieOptions::default()
        },
        ..BffCookieOptions::default()
    }
}

fn app_login_session(store: &MemorySessionStore) -> String {
    run(store.create(SessionData::new(TokenBundle::new(""), SystemTime::now()))).unwrap()
}

fn shared_bff(fixture: &Fixture, store: Arc<MemorySessionStore>) -> udibo_oauth2::bff::BffBuilder {
    fixture
        .bff_with_store(store)
        .session_mode(SessionMode::Shared)
        .cookie(app_cookie())
}

fn stored_access_token(store: &MemorySessionStore, value: &str) -> String {
    run(store.read(value))
        .unwrap()
        .unwrap()
        .tokens
        .access_token
        .expose_secret()
        .to_owned()
}

#[test]
fn attaches_tokens_to_the_apps_existing_session_instead_of_minting_its_own() {
    let fixture = fixture();
    let store = Arc::new(MemorySessionStore::new());
    let login_session = app_login_session(&store);
    let app = App::new(shared_bff(&fixture, store.clone()).build().unwrap());
    let pair = format!("session_id={login_session}");

    let callback = app.complete_login_with(&fixture, "/auth/login?return_to=/welcome", |request| {
        request.cookie(&pair)
    });
    assert_eq!(callback.status(), StatusCode::FOUND);

    assert_eq!(
        cookie_value(&callback, "session_id"),
        None,
        "the app's cookie is unchanged, so re-stamping it would only replace the app's attributes"
    );
    assert!(!stored_access_token(&store, &login_session).is_empty());
}

#[test]
fn keeps_a_remember_me_cookies_attributes_by_never_re_setting_an_unchanged_value() {
    let fixture = fixture_with(Duration::from_secs(1));
    let store = Arc::new(MemorySessionStore::new());
    let login_session = app_login_session(&store);
    let app = App::new(
        shared_bff(&fixture, store.clone())
            .refresh_skew(Duration::from_secs(60))
            .build()
            .unwrap(),
    );
    let pair = format!("session_id={login_session}");
    app.complete_login_with(&fixture, "/auth/login?return_to=/welcome", |request| {
        request.cookie(&pair)
    });
    let before = stored_access_token(&store, &login_session);

    let refreshed = app.send(Req::get("/api/me").cookie(&pair).header("x-csrf", "1"));
    assert_eq!(refreshed.status(), StatusCode::OK, "{refreshed:?}");
    assert!(
        refreshed.headers().get(SET_COOKIE).is_none(),
        "a token refresh that keeps the cookie value must not re-stamp the cookie either"
    );
    let after = stored_access_token(&store, &login_session);
    assert!(!after.is_empty());
    assert_ne!(after, before);
}

#[test]
fn falls_back_to_creating_a_session_when_no_cookie_is_present_at_callback() {
    let fixture = fixture();
    let app = App::new(
        shared_bff(&fixture, Arc::new(MemorySessionStore::new()))
            .session_max_age(Duration::from_secs(60))
            .build()
            .unwrap(),
    );

    let callback = app.complete_login(&fixture);
    assert_eq!(callback.status(), StatusCode::FOUND);
    assert!(cookie_value(&callback, "session_id").is_some());
}

#[test]
fn returns_is_authenticated_false_when_theres_no_cookie() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());

    let response = app.get("/auth/session");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json(&response),
        json!({ "isAuthenticated": false, "user": null })
    );
}

struct Fixed(Value);

#[async_trait]
impl ResolveUser for Fixed {
    async fn resolve_user(
        &self,
        _tokens: &TokenBundle,
        _claims: Option<UserInfoClaims>,
    ) -> Result<Option<UserInfoClaims>, ServiceError> {
        Ok(self.0.as_object().cloned())
    }
}

fn resolving(fixture: &Fixture, user: Value) -> App {
    App::new(
        fixture
            .bff()
            .resolve_user(Arc::new(Fixed(user)))
            .build()
            .unwrap(),
    )
}

#[test]
fn returns_is_authenticated_true_and_the_user_claims_after_login() {
    let fixture = fixture();
    let app = resolving(&fixture, json!({ "id": "user-1", "plan": "enterprise" }));
    let cookie = app.login_cookie(&fixture);

    let body = json(&app.send(Req::get("/auth/session").cookie(&cookie)));
    assert_eq!(body["isAuthenticated"], true);
    assert_eq!(
        body["user"],
        json!({ "id": "user-1", "plan": "enterprise" })
    );
}

fn read(bff: &Bff, cookie: Option<&str>) -> SessionRead {
    let request = match cookie {
        Some(cookie) => Req::get("/page").cookie(cookie),
        None => Req::get("/page"),
    };
    run(bff.read_session(&request.build())).unwrap()
}

fn user_sub() -> Map<String, Value> {
    let mut user = Map::new();
    user.insert("sub".to_owned(), Value::from("user-1"));
    user
}

fn test_session(bff: &Bff, created_at: Option<SystemTime>) -> String {
    let mut session = TestSession::default().with_user(user_sub());
    if let Some(created_at) = created_at {
        session = session.with_created_at(created_at);
    }
    run(create_test_session(bff, session)).unwrap()
}

fn ago(seconds: u64) -> SystemTime {
    SystemTime::now() - Duration::from_secs(seconds)
}

#[test]
fn reports_nobody_signed_in_when_the_request_carries_no_session_cookie() {
    let fixture = fixture();
    let bff = fixture.bff().build().unwrap();

    let session = read(&bff, None);

    assert!(!session.state.is_authenticated);
    assert_eq!(session.state.user, None);
    assert_eq!(session.state.session_expires_in, None);
    assert_eq!(session.state.logout_url, None);
    assert!(session.set_cookies.is_empty());
}

#[test]
fn reports_the_signed_in_user_when_the_token_expires_and_how_to_sign_out_and_no_token() {
    let fixture = fixture();
    let app = resolving(&fixture, json!({ "sub": "user-1", "plan": "enterprise" }));
    let cookie = app.login_cookie(&fixture);

    let session = read(&app.bff, Some(&cookie)).state;

    assert!(session.is_authenticated);
    assert_eq!(
        session.user.map(Value::Object),
        Some(json!({ "sub": "user-1", "plan": "enterprise" }))
    );
    assert_eq!(session.logout_url.as_deref(), Some("/auth/logout"));
    assert!(
        session
            .session_expires_in
            .is_some_and(|seconds| seconds > 0),
        "sessionExpiresIn was {:?}",
        session.session_expires_in
    );
}

#[test]
fn answers_what_the_session_probe_answers_for_the_same_session() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let cookie = app.login_cookie(&fixture);

    let probed = json(&app.send(Req::get("/auth/session").cookie(&cookie)));
    let read = read(&app.bff, Some(&cookie)).state;

    assert_eq!(
        json!({
            "isAuthenticated": read.is_authenticated,
            "user": read.user,
            "sessionExpiresIn": read.session_expires_in,
            "logoutUrl": read.logout_url,
        }),
        probed
    );
}

#[test]
fn needs_no_csrf_header_because_it_never_answers_a_browser_directly() {
    let fixture = fixture();
    let app = App::new(fixture.csrf_bff().build().unwrap());
    let cookie = test_session(&app.bff, None);

    let probe = app.send(Req::get("/auth/session").cookie(&cookie));
    assert_eq!(probe.status(), StatusCode::FORBIDDEN);
    assert!(read(&app.bff, Some(&cookie)).state.is_authenticated);
}

#[test]
fn reports_nobody_signed_in_for_a_cookie_the_store_no_longer_holds() {
    let fixture = fixture();
    let bff = fixture.bff().build().unwrap();

    let session = read(&bff, Some(&format!("{SESSION}=forgotten")));

    assert!(!session.state.is_authenticated);
}

#[test]
fn destroys_a_session_older_than_session_max_age_and_clears_its_cookie() {
    let fixture = fixture();
    let store = Arc::new(MemorySessionStore::new());
    let bff = fixture
        .bff_with_store(store.clone())
        .session_max_age(Duration::from_secs(60))
        .build()
        .unwrap();
    let cookie = test_session(&bff, Some(ago(61)));

    let session = read(&bff, Some(&cookie));

    assert!(!session.state.is_authenticated);
    let cleared: Vec<&str> = session
        .set_cookies
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert!(cleared.join("\n").contains("Max-Age=0"), "{cleared:?}");
    let (_, value) = cookie.split_once('=').unwrap();
    assert!(run(store.read(value)).unwrap().is_none());
}

#[test]
fn keeps_a_session_younger_than_session_max_age_without_touching_its_cookie() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .session_max_age(Duration::from_secs(60))
        .build()
        .unwrap();
    let cookie = test_session(&bff, Some(ago(59)));

    let session = read(&bff, Some(&cookie));

    assert!(session.state.is_authenticated);
    assert!(session.set_cookies.is_empty());
}

#[test]
fn leaves_the_sessions_age_to_the_app_in_session_mode_shared() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .session_mode(SessionMode::Shared)
        .session_max_age(Duration::from_secs(60))
        .cookie(app_cookie())
        .build()
        .unwrap();
    let cookie = test_session(&bff, Some(ago(3600)));

    assert!(read(&bff, Some(&cookie)).state.is_authenticated);
}

#[test]
fn the_session_probe_reads_an_empty_session_cookie_as_signed_out() {
    let fixture = fixture();
    let app = App::new(fixture.csrf_bff().build().unwrap());

    let response = app.send(Req::get("/auth/session").cookie(&format!("{SESSION}=")));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json(&response),
        json!({"isAuthenticated": false, "user": null})
    );
}

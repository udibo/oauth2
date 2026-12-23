//! `describe("attachToken middleware")`. The `/api/*` route answers the
//! `Authorization` header `attach_token` set, and the cases look its token
//! up in the server's store in place of the resource server's `protect`.
//! Three TypeScript cases test Hono's request object (immutable raw
//! headers, a Node adapter's native `Request`, the inbound abort signal):
//! `attach_token` edits the caller's `http::request::Parts` in place and
//! never touches the body, so they have no Rust counterpart.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use http::StatusCode;
use http::header::SET_COOKIE;
use serde_json::Value;
use udibo_oauth2::Response;
use udibo_oauth2::bff::{
    BackchannelLogout, BackchannelLogoutSubject, EncryptedCookieSessionStore, LogoutTokenVerifier,
    MemorySessionStore, SessionData, SessionStore,
};
use udibo_oauth2::client::{DirectClient, DirectClientOptions};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::services::async_trait;
use udibo_oauth2_testing::bff::{AuthenticatedTestSession, create_authenticated_test_session};

use crate::{
    App, CLIENT_ID, CLIENT_SECRET, Fixture, ISSUER, REDIRECT_URI, Req, SESSION, Setup, bearer_user,
    cookie_value, fixture, fixture_with, test_client, test_user,
};

struct Subject(BackchannelLogoutSubject);

#[async_trait]
impl LogoutTokenVerifier for Subject {
    async fn verify_logout_token(
        &self,
        _logout_token: &str,
    ) -> Result<Option<BackchannelLogoutSubject>, ServiceError> {
        Ok(Some(self.0.clone()))
    }
}

/// Back-channel logout whose verifier accepts every token as naming
/// `sub` and `sid`.
pub(crate) fn verifier(sub: Option<&str>, sid: Option<&str>) -> BackchannelLogout {
    BackchannelLogout::new(Arc::new(Subject(BackchannelLogoutSubject {
        sub: sub.map(str::to_owned),
        sid: sid.map(str::to_owned),
    })))
}

#[test]
fn attaches_authorization_bearer_to_in_process_api_calls() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let cookie = crate::run(create_authenticated_test_session(
        &app.bff,
        fixture.tokens.as_ref(),
        AuthenticatedTestSession::new(test_client()).with_user(test_user()),
    ))
    .unwrap();

    let response = app.send(Req::get("/api/me").cookie(&cookie));
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(bearer_user(&fixture, &response).as_deref(), Some("user-1"));
}

fn refreshing(fixture: &Fixture, store: Arc<dyn SessionStore>) -> udibo_oauth2::bff::BffBuilder {
    fixture
        .bff_with_store(store)
        .default_return_to("/")
        .refresh_skew(Duration::from_secs(60))
}

fn signed_in(fixture: &Fixture, app: &App) -> String {
    cookie_value(&app.complete_login(fixture), SESSION).unwrap()
}

fn call_api(fixture: &Fixture, app: &App, value: &str) -> Response {
    let response = app.send(
        Req::get("/api/me")
            .cookie(&format!("{SESSION}={value}"))
            .header("x-csrf", "1"),
    );
    assert_eq!(response.status(), StatusCode::OK, "{response:?}");
    assert_eq!(bearer_user(fixture, &response).as_deref(), Some("user-1"));
    response
}

fn stored(store: &MemorySessionStore, value: &str) -> SessionData {
    crate::run(store.read(value)).unwrap().unwrap()
}

fn access_token(data: &SessionData) -> String {
    data.tokens.access_token.expose_secret().to_owned()
}

#[test]
fn refreshes_the_access_token_when_its_near_expiry_and_updates_the_session() {
    let fixture = fixture_with(Duration::from_secs(1));
    let store = Arc::new(MemorySessionStore::new());
    let app = App::new(refreshing(&fixture, store.clone()).build().unwrap());
    let session = signed_in(&fixture, &app);
    let before = access_token(&stored(&store, &session));

    let response = call_api(&fixture, &app, &session);

    assert!(
        response.headers().get(SET_COOKIE).is_none(),
        "a stateful store keeps the cookie value, so nothing needs re-setting"
    );
    let after = access_token(&stored(&store, &session));
    assert!(!after.is_empty());
    assert_ne!(after, before);
}

#[test]
fn re_sets_the_cookie_when_a_stateless_store_rotates_its_value_on_refresh() {
    let fixture = fixture_with(Duration::from_secs(1));
    let store = EncryptedCookieSessionStore::builder("0123456789abcdef0123456789abcdef")
        .build()
        .unwrap();
    let app = App::new(refreshing(&fixture, Arc::new(store)).build().unwrap());
    let session = signed_in(&fixture, &app);

    let response = call_api(&fixture, &app, &session);

    let rotated = cookie_value(&response, SESSION).unwrap();
    assert_ne!(rotated, session);
}

fn seed_id_token(store: &MemorySessionStore, value: &str) -> SessionData {
    let mut seeded = stored(store, value);
    seeded.tokens.id_token = Some("earlier-id-token".into());
    crate::run(store.update(value, seeded.clone())).unwrap();
    seeded
}

fn fresh_id_token() -> String {
    id_token_from(ISSUER)
}

fn id_token_from(issuer: &str) -> String {
    let claims = serde_json::json!({
        "iss": issuer,
        "sub": "user-1",
        "aud": CLIENT_ID,
        "exp": 4_102_444_800_u64,
        "iat": crate::now_seconds(),
    });
    crate::sign_id_token(&claims)
}

fn id_token(data: &SessionData) -> Option<String> {
    data.tokens
        .id_token
        .as_ref()
        .map(|token| token.expose_secret().to_owned())
}

#[test]
fn keeps_the_sessions_id_token_when_a_refresh_response_carries_none() {
    let fixture = fixture_with(Duration::from_secs(1));
    let store = Arc::new(MemorySessionStore::new());
    let app = App::new(refreshing(&fixture, store.clone()).build().unwrap());
    let session = signed_in(&fixture, &app);
    let seeded = seed_id_token(&store, &session);

    call_api(&fixture, &app, &session);

    let refreshed = stored(&store, &session);
    assert_ne!(access_token(&refreshed), access_token(&seeded));
    assert_eq!(id_token(&refreshed).as_deref(), Some("earlier-id-token"));
}

#[test]
fn replaces_the_sessions_id_token_with_the_one_a_refresh_response_carries() {
    let fixture = fixture_with(Duration::from_secs(1));
    let store = Arc::new(MemorySessionStore::new());
    let app = App::new(refreshing(&fixture, store.clone()).build().unwrap());
    let session = signed_in(&fixture, &app);
    let mut seeded = stored(&store, &session);
    seeded.tokens.id_token = Some(fresh_id_token().into());
    crate::run(store.update(&session, seeded.clone())).unwrap();
    let fresh = fresh_id_token();
    let issued = fresh.clone();
    fixture
        .http
        .tamper_tokens(Some(Arc::new(move |grant_type, body| {
            if grant_type == "refresh_token" {
                body["id_token"] = Value::from(issued.clone());
            }
        })));

    call_api(&fixture, &app, &session);

    let refreshed = stored(&store, &session);
    assert_ne!(access_token(&refreshed), access_token(&seeded));
    assert_eq!(id_token(&refreshed), Some(fresh));
}

#[test]
fn keeps_the_sessions_sid_across_a_refresh_so_back_channel_logout_still_matches() {
    let fixture = fixture_with(Duration::from_secs(1));
    let store = Arc::new(MemorySessionStore::new());
    let app = App::new(
        refreshing(&fixture, store.clone())
            .backchannel_logout(verifier(None, Some("S1")))
            .build()
            .unwrap(),
    );
    let session = signed_in(&fixture, &app);
    let mut seeded = stored(&store, &session);
    seeded.sid = Some("S1".to_owned());
    crate::run(store.update(&session, seeded.clone())).unwrap();

    call_api(&fixture, &app, &session);
    assert_ne!(
        access_token(&stored(&store, &session)),
        access_token(&seeded)
    );

    let logout = app.send(Req::post("/auth/backchannel").form("logout_token=tok"));
    assert_eq!(logout.status(), StatusCode::OK);

    assert!(crate::run(store.read(&session)).unwrap().is_none());
}

#[test]
fn accepts_a_refreshed_id_token_from_the_issuer_at_the_origin_resolve_origin_gives() {
    const PREVIEW: &str = "http://preview.localhost";
    let fixture = fixture_with(Duration::from_secs(1));
    let store = Arc::new(MemorySessionStore::new());
    let signing_in = App::new(refreshing(&fixture, store.clone()).build().unwrap());
    let session = signed_in(&fixture, &signing_in);
    let before = access_token(&stored(&store, &session));
    let client = Arc::new(
        DirectClient::new(
            DirectClientOptions::new(CLIENT_ID, fixture.http.clone())
                .with_client_secret(CLIENT_SECRET)
                .with_redirect_uri(REDIRECT_URI)
                .with_issuer(ISSUER)
                .with_id_token_keys(crate::test_id_token_keys())
                .with_allow_insecure_endpoints(true),
        )
        .unwrap(),
    );
    let at_preview = App::new(
        fixture
            .setup(Setup {
                client: Some(client),
                store: Some(store.clone()),
                ..Setup::default()
            })
            .refresh_skew(Duration::from_secs(60))
            .resolve_origin(Arc::new(|_| Some(PREVIEW.to_owned())))
            .build()
            .unwrap(),
    );
    let at_preview_token = id_token_from(PREVIEW);
    let issued = at_preview_token.clone();
    fixture
        .http
        .tamper_tokens(Some(Arc::new(move |grant_type, body| {
            if grant_type == "refresh_token" {
                body["id_token"] = Value::from(issued.clone());
            }
        })));

    call_api(&fixture, &at_preview, &session);

    let refreshed = stored(&store, &session);
    assert_ne!(access_token(&refreshed), before);
    assert_eq!(id_token(&refreshed), Some(at_preview_token));
}

#[test]
fn refuses_a_host_that_ends_in_a_dot_before_resolving_its_origin() {
    let fixture = fixture();
    let origins = Arc::new(AtomicUsize::new(0));
    let resolved = origins.clone();
    let app = App::new(
        fixture
            .bff()
            .resolve_origin(Arc::new(move |_| {
                resolved.fetch_add(1, Ordering::SeqCst);
                None
            }))
            .build()
            .unwrap(),
    );
    let session = signed_in(&fixture, &app);
    origins.store(0, Ordering::SeqCst);

    let response = app.send(
        Req::get("/api/me")
            .cookie(&format!("{SESSION}={session}"))
            .header("host", "app.example."),
    );

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(crate::json(&response)["error"], "invalid_request");
    assert_eq!(origins.load(Ordering::SeqCst), 0);
    assert_eq!(app.api_calls(), 0);
}

#[test]
fn refuses_a_host_that_ends_in_a_dot_on_a_request_carrying_a_bearer() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());

    let response = app.send(
        Req::get("/api/me")
            .header("authorization", "Bearer inbound")
            .header("host", "app.example."),
    );

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(crate::json(&response)["error"], "invalid_request");
    assert_eq!(app.api_calls(), 0);
}

//! `describe("session cookie size")`. `protect` runs in the proxy slice;
//! here the refresh case runs through `attach_token`, which answers the
//! 500 itself rather than throw to the framework.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use http::StatusCode;
use http::request::Parts;
use serde_json::{Map, Value, json};
use udibo_oauth2::Response;
use udibo_oauth2::bff::{
    BffCallbackError, BffCookieOptions, EncryptedCookieSessionStore, MemorySessionStore,
    OnCallbackError, SessionCookieTooLarge, SessionMode,
};
use udibo_oauth2::client::TokenBundle;
use udibo_oauth2::services::async_trait;
use udibo_oauth2_testing::bff::{TestSession, create_test_session, read_test_session};

use crate::{
    App, ES256, ML_DSA_44, Req, SESSION, SpyStore, cookie_value, fixture, jar, json, run,
    set_cookies, sized_tokens, text,
};

const SECRET: &str = "a-session-secret-of-at-least-32-bytes!!";

fn encrypted_store() -> Arc<EncryptedCookieSessionStore> {
    Arc::new(
        EncryptedCookieSessionStore::builder(SECRET)
            .build()
            .unwrap(),
    )
}

#[derive(Default)]
struct Recorded(Mutex<Vec<BffCallbackError>>);

#[async_trait]
impl OnCallbackError for Recorded {
    async fn on_callback_error(&self, _request: &Parts, error: BffCallbackError) -> Response {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(error);
        text(StatusCode::BAD_REQUEST, "sign-in failed")
    }
}

#[test]
fn refuses_a_sign_in_whose_ml_dsa_44_tokens_would_not_fit_in_the_session_cookie() {
    let fixture = fixture();
    fixture.issue_on_sign_in(&sized_tokens(ML_DSA_44));
    let app = App::new(fixture.bff_with_store(encrypted_store()).build().unwrap());
    let response = app.complete_login(&fixture);

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json(&response),
        json!({
            "error": "server_error",
            "error_description": "the session is too large to store in a cookie",
        })
    );
    assert_eq!(cookie_value(&response, SESSION), None);
}

#[test]
fn passes_on_callback_error_a_cause_that_names_the_size_the_limit_and_the_fix() {
    let fixture = fixture();
    fixture.issue_on_sign_in(&sized_tokens(ML_DSA_44));
    let errors = Arc::new(Recorded::default());
    let app = App::new(
        fixture
            .bff_with_store(encrypted_store())
            .on_callback_error(errors.clone())
            .build()
            .unwrap(),
    );
    app.complete_login(&fixture);

    let errors = errors.0.lock().unwrap();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].error, "server_error");
    let cause = errors[0].cause.as_ref().unwrap();
    let too_large = cause.downcast_ref::<SessionCookieTooLarge>().unwrap();
    assert_eq!(too_large.limit, 3900);
    assert!(too_large.size > 3900);
    let message = too_large.to_string();
    assert!(
        message.contains(&format!("{} bytes", too_large.size)),
        "{message}"
    );
    assert!(message.contains("stateful SessionStore"), "{message}");
}

#[test]
fn signs_in_with_es256_tokens_in_the_session_cookie() {
    let fixture = fixture();
    let tokens = sized_tokens(ES256);
    fixture.issue_on_sign_in(&tokens);
    let bff = fixture.bff_with_store(encrypted_store()).build().unwrap();
    let app = App::new(bff.clone());
    let response = app.complete_login(&fixture);

    assert_eq!(response.status(), StatusCode::FOUND);
    let pair = jar(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("oauth2_session="))
        .unwrap();
    assert!(pair.len() <= 3900);
    let session = run(read_test_session(&bff, &pair)).unwrap().unwrap();
    assert_eq!(
        session.tokens.id_token.unwrap().expose_secret(),
        tokens.id_token
    );
}

#[test]
fn signs_in_with_ml_dsa_44_tokens_when_a_stateful_store_keeps_them() {
    let fixture = fixture();
    let tokens = sized_tokens(ML_DSA_44);
    fixture.issue_on_sign_in(&tokens);
    let bff = fixture
        .bff_with_store(Arc::new(MemorySessionStore::new()))
        .build()
        .unwrap();
    let app = App::new(bff.clone());
    let response = app.complete_login(&fixture);

    assert_eq!(response.status(), StatusCode::FOUND);
    let cookie = format!("{SESSION}={}", cookie_value(&response, SESSION).unwrap());
    let session = run(read_test_session(&bff, &cookie)).unwrap().unwrap();
    assert_eq!(
        session.tokens.id_token.unwrap().expose_secret(),
        tokens.id_token
    );
}

#[test]
fn destroys_a_stored_session_whose_cookie_value_would_not_fit() {
    let fixture = fixture();
    let store = SpyStore::new(Arc::new(MemorySessionStore::new()));
    let oversized = "s".repeat(4000);
    store.answer_create(&oversized);
    let app = App::new(fixture.bff_with_store(store.clone()).build().unwrap());
    let response = app.complete_login(&fixture);

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(store.destroyed(), vec![oversized]);
    assert_eq!(cookie_value(&response, SESSION), None);
}

#[test]
fn keeps_the_apps_session_when_its_update_would_not_fit_in_session_mode_shared() {
    let fixture = fixture();
    let store = SpyStore::new(encrypted_store());
    fixture.issue_on_sign_in(&sized_tokens(ML_DSA_44));
    let bff = fixture
        .bff_with_store(store.clone())
        .session_mode(SessionMode::Shared)
        .build()
        .unwrap();
    let mut user = Map::new();
    user.insert("sub".to_owned(), Value::from("user-1"));
    let cookie = run(create_test_session(
        &bff,
        TestSession::new().with_user(user),
    ))
    .unwrap();
    let app = App::new(bff);
    let response =
        app.complete_login_with(&fixture, "/auth/login", |request| request.cookie(&cookie));

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(store.destroyed().is_empty());
    assert_eq!(cookie_value(&response, SESSION), None);
}

#[test]
fn fails_a_refresh_in_attach_token_whose_ml_dsa_44_tokens_would_not_fit_and_clears_the_cookie() {
    let fixture = fixture();
    let bff = fixture.bff_with_store(encrypted_store()).build().unwrap();
    let seeded = sized_tokens(ES256);
    let mut tokens = TokenBundle::new(seeded.access_token);
    tokens.id_token = Some(seeded.id_token.into());
    tokens.access_token_expires_at = Some(SystemTime::UNIX_EPOCH);
    let cookie = run(create_test_session(
        &bff,
        TestSession::new()
            .with_tokens(tokens)
            .with_refresh_token("refresh-1"),
    ))
    .unwrap();
    fixture.http.can_tokens(Some(Arc::new(|grant| {
        (grant == "refresh_token").then(|| {
            let tokens = sized_tokens(ML_DSA_44);
            (
                StatusCode::OK,
                json!({
                    "access_token": tokens.access_token,
                    "token_type": "Bearer",
                    "id_token": tokens.id_token,
                    "refresh_token": "refresh-2",
                }),
            )
        })
    })));
    let app = App::new(bff);
    let response = app.send(Req::get("/api/me").cookie(&cookie));

    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let session_cookies: Vec<String> = set_cookies(&response)
        .into_iter()
        .filter(|header| header.starts_with("oauth2_session="))
        .collect();
    assert_eq!(session_cookies.len(), 1);
    assert!(
        session_cookies[0].starts_with("oauth2_session=;"),
        "{session_cookies:?}"
    );
    assert!(
        session_cookies[0].contains("Max-Age=0"),
        "{session_cookies:?}"
    );
}

#[test]
fn keeps_the_iss_and_sub_of_a_held_id_token_when_a_refresh_drops_it_from_the_cookie() {
    let fixture = fixture();
    let bff = fixture.bff_with_store(encrypted_store()).build().unwrap();
    let seeded = sized_tokens(ES256);
    let mut tokens = TokenBundle::new(seeded.access_token);
    tokens.id_token = Some(seeded.id_token.into());
    tokens.access_token_expires_at = Some(SystemTime::UNIX_EPOCH);
    let cookie = run(create_test_session(
        &bff,
        TestSession::new()
            .with_tokens(tokens)
            .with_refresh_token("refresh-1"),
    ))
    .unwrap();
    fixture.http.can_tokens(Some(Arc::new(|grant| {
        (grant == "refresh_token").then(|| {
            (
                StatusCode::OK,
                json!({
                    "access_token": sized_tokens(ES256).access_token,
                    "token_type": "Bearer",
                    "id_token": sized_tokens(ML_DSA_44).id_token,
                    "refresh_token": "refresh-2",
                }),
            )
        })
    })));
    let app = App::new(bff.clone());
    let response = app.send(Req::get("/api/me").cookie(&cookie));

    assert_eq!(response.status(), StatusCode::OK);
    let pair = jar(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("oauth2_session="))
        .unwrap();
    let session = run(read_test_session(&bff, &pair)).unwrap().unwrap();
    assert_eq!(session.tokens.id_token, None);
    assert_eq!(
        session.sub.as_deref(),
        Some("9f1c2b7e-4d3a-4e8b-a6f0-2c5d8e1b3a79")
    );
    assert_eq!(session.iss.as_deref(), Some(crate::ISSUER));
}

const LONG_NAME: &str = "app_session_cookie_with_a_long_name";

fn sign_in_with_cookie_value(value: &str) -> Response {
    let fixture = fixture();
    let store = SpyStore::new(Arc::new(MemorySessionStore::new()));
    store.answer_create(value);
    let mut cookie = BffCookieOptions::default();
    cookie.cookie.name = Some(LONG_NAME.to_owned());
    cookie.cookie.secure = Some(false);
    let app = App::new(
        fixture
            .bff_with_store(store)
            .cookie(cookie)
            .build()
            .unwrap(),
    );
    app.complete_login(&fixture)
}

#[test]
fn sends_a_cookie_of_exactly_3900_bytes() {
    let value = "v".repeat(3900 - LONG_NAME.len() - 1);
    let response = sign_in_with_cookie_value(&value);

    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(cookie_value(&response, LONG_NAME), Some(value));
}

#[test]
fn refuses_a_cookie_of_3901_bytes() {
    let response = sign_in_with_cookie_value(&"v".repeat(3901 - LONG_NAME.len() - 1));

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(cookie_value(&response, LONG_NAME), None);
}

#[test]
fn counts_the_value_as_it_is_percent_encoded_in_the_cookie() {
    let response =
        sign_in_with_cookie_value(&format!("{},", "v".repeat(3900 - LONG_NAME.len() - 2)));

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(cookie_value(&response, LONG_NAME), None);
}

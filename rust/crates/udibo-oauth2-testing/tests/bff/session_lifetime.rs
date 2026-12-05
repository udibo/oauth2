//! `describe("session lifetime")`.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http::StatusCode;
use serde_json::{Map, Value};
use udibo_oauth2::bff::{
    Bff, BffConfigError, BffCookieOptions, CookieMaxAge, CookieOptions,
    EncryptedCookieSessionStore, MemorySessionStore, SessionData, SessionMode, SessionStore,
};
use udibo_oauth2::client::TokenBundle;
use udibo_oauth2_testing::bff::{TestSession, create_test_session};

use crate::{
    App, Fixture, Req, SESSION, cookie_value, fixture, fixture_with, json, run, set_cookies,
};

const DAY: u64 = 24 * 60 * 60;
const DEFAULT_SECONDS: u64 = 14 * DAY;

fn random_secret() -> Vec<u8> {
    let mut secret = vec![0u8; 32];
    udibo_oauth2::crypto::fill_random(&mut secret);
    secret
}

fn session_set_cookie(fixture: &Fixture, bff: Bff) -> String {
    let name = bff.cookie_name().to_owned();
    let app = App::new(bff);
    set_cookies(&app.complete_login(fixture))
        .into_iter()
        .find(|cookie| cookie.starts_with(&format!("{name}=")))
        .unwrap()
}

fn cookie(max_age: Option<CookieMaxAge>, name: Option<&str>) -> BffCookieOptions {
    BffCookieOptions {
        cookie: CookieOptions {
            name: name.map(str::to_owned),
            secure: Some(false),
            ..CookieOptions::default()
        },
        max_age,
        ..BffCookieOptions::default()
    }
}

fn user() -> Map<String, Value> {
    let mut user = Map::new();
    user.insert("sub".to_owned(), Value::from("user-1"));
    user
}

fn session_created(bff: &Bff, created_at: SystemTime) -> String {
    run(create_test_session(
        bff,
        TestSession::new()
            .with_user(user())
            .with_created_at(created_at),
    ))
    .unwrap()
}

fn ago(by: Duration) -> SystemTime {
    SystemTime::now() - by
}

#[test]
fn gives_a_bff_configured_with_no_cookie_or_session_options_a_max_age() {
    let fixture = fixture();
    let set_cookie = session_set_cookie(&fixture, fixture.bff().build().unwrap());
    assert!(
        set_cookie.contains(&format!("Max-Age={DEFAULT_SECONDS}")),
        "{set_cookie}"
    );
}

#[test]
fn matches_the_cookies_max_age_to_the_stateless_stores_default_bound() {
    let fixture = fixture();
    let store = Arc::new(
        EncryptedCookieSessionStore::builder(random_secret())
            .build()
            .unwrap(),
    );
    let seconds = store.max_age().unwrap().as_secs();
    let set_cookie = session_set_cookie(&fixture, fixture.bff_with_store(store).build().unwrap());
    assert!(
        set_cookie.contains(&format!("Max-Age={seconds}")),
        "{set_cookie}"
    );
}

#[test]
fn derives_the_cookies_max_age_from_session_max_age() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .session_max_age(Duration::from_secs(3 * DAY))
        .build()
        .unwrap();
    let set_cookie = session_set_cookie(&fixture, bff);
    assert!(
        set_cookie.contains(&format!("Max-Age={}", 3 * DAY)),
        "{set_cookie}"
    );
}

#[test]
fn re_stamps_the_max_age_when_a_refresh_rotates_the_cookie_not_only_at_the_callback() {
    let fixture = fixture_with(Duration::from_secs(1));
    let store = Arc::new(
        EncryptedCookieSessionStore::builder(random_secret())
            .build()
            .unwrap(),
    );
    let bff = fixture
        .bff_with_store(store)
        .refresh_skew(Duration::from_secs(60))
        .build()
        .unwrap();
    let app = App::new(bff);
    let callback = app.complete_login(&fixture);
    let session = cookie_value(&callback, SESSION).unwrap();

    let response = app.send(
        Req::get("/api/me")
            .cookie(&format!("{SESSION}={session}"))
            .header("x-csrf", "1"),
    );
    assert_eq!(response.status(), StatusCode::OK);
    let rotated = set_cookies(&response)
        .into_iter()
        .find(|cookie| cookie.starts_with("oauth2_session="))
        .unwrap();
    assert!(!rotated.starts_with(&format!("oauth2_session={session};")));
    assert!(
        rotated.contains(&format!("Max-Age={DEFAULT_SECONDS}")),
        "{rotated}"
    );
}

#[test]
fn refuses_a_cookie_max_age_shorter_than_the_session_lifetime() {
    let error = fixture()
        .bff()
        .cookie(cookie(
            Some(CookieMaxAge::Duration(Duration::from_secs(3600))),
            None,
        ))
        .build()
        .unwrap_err();
    assert!(matches!(
        error,
        BffConfigError::CookieShorterThanSession { .. }
    ));
    assert!(
        error
            .to_string()
            .contains("the browser drops the cookie while the session stays active and listed")
    );
}

#[test]
fn refuses_a_store_that_outlives_the_cookie_the_bff_would_write() {
    let fixture = fixture();
    let store = Arc::new(
        EncryptedCookieSessionStore::builder(random_secret())
            .max_age(Duration::from_secs(30 * DAY))
            .build()
            .unwrap(),
    );
    let message = fixture
        .bff_with_store(store)
        .build()
        .unwrap_err()
        .to_string();
    assert!(
        message.contains("shorter than the session lifetime (2592000s)"),
        "{message}"
    );
}

#[test]
fn points_a_store_cookie_mismatch_at_session_max_age_the_option_never_set() {
    let fixture = fixture();
    let store = Arc::new(
        EncryptedCookieSessionStore::builder(random_secret())
            .max_age(Duration::from_secs(30 * DAY))
            .build()
            .unwrap(),
    );
    let message = fixture
        .bff_with_store(store)
        .build()
        .unwrap_err()
        .to_string();
    assert!(
        message.contains(&format!("Set session_max_age to {}s", 30 * DAY)),
        "the remedy must name the option and the value that resolves it: {message}"
    );
    assert!(!message.contains("Raise the cookie's max_age"), "{message}");
}

#[test]
fn accepts_a_cookie_that_outlives_the_session_which_ends_first() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .session_max_age(Duration::from_secs(DAY))
        .cookie(cookie(
            Some(CookieMaxAge::Duration(Duration::from_secs(2 * DAY))),
            None,
        ))
        .build()
        .unwrap();
    let set_cookie = session_set_cookie(&fixture, bff);
    assert!(
        set_cookie.contains(&format!("Max-Age={}", 2 * DAY)),
        "{set_cookie}"
    );
}

#[test]
fn rejects_a_lifetime_past_the_400_day_cookie_cap_at_construction() {
    let message = fixture()
        .bff()
        .session_max_age(Duration::from_secs(401 * DAY))
        .build()
        .unwrap_err()
        .to_string();
    assert!(message.contains("must not exceed 400 days"), "{message}");
}

#[test]
fn bounds_the_server_side_session_when_the_cookie_max_age_is_session() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .session_max_age(Duration::from_secs(DAY))
        .cookie(cookie(Some(CookieMaxAge::Session), None))
        .build()
        .unwrap();
    let set_cookie = session_set_cookie(&fixture, bff.clone());
    assert!(!set_cookie.contains("Max-Age"), "{set_cookie}");

    let cookie = session_created(&bff, ago(Duration::from_millis(DAY * 1000 + 1)));
    let app = App::new(bff);
    let response = app.send(Req::get("/auth/session").cookie(&cookie));
    assert_eq!(json(&response)["isAuthenticated"], false);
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
    let cookie = session_created(&bff, ago(Duration::from_secs(61)));
    let app = App::new(bff);
    let response = app.send(Req::get("/auth/session").cookie(&cookie));

    assert_eq!(json(&response)["isAuthenticated"], false);
    assert!(set_cookies(&response).join("\n").contains("Max-Age=0"));
    let value = cookie.split_once('=').unwrap().1;
    assert!(run(store.read(value)).unwrap().is_none());
}

#[test]
fn keeps_a_session_younger_than_session_max_age() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .session_max_age(Duration::from_secs(60))
        .build()
        .unwrap();
    let cookie = session_created(&bff, ago(Duration::from_secs(59)));
    let app = App::new(bff);
    let response = app.send(Req::get("/auth/session").cookie(&cookie));
    assert_eq!(json(&response)["isAuthenticated"], true);
}

#[test]
fn leaves_the_sessions_age_to_the_app_in_session_mode_shared() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .session_mode(SessionMode::Shared)
        .session_max_age(Duration::from_secs(60))
        .cookie(cookie(None, Some("session_id")))
        .build()
        .unwrap();
    let cookie = session_created(&bff, ago(Duration::from_secs(3600)));
    let app = App::new(bff);
    let response = app.send(Req::get("/auth/session").cookie(&cookie));
    assert_eq!(json(&response)["isAuthenticated"], true);
}

#[test]
fn does_not_age_out_a_session_whose_created_at_a_store_failed_to_preserve() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .session_max_age(Duration::from_secs(60))
        .build()
        .unwrap();
    let cookie = session_created(&bff, SystemTime::UNIX_EPOCH);
    let app = App::new(bff);
    let response = app.send(Req::get("/auth/session").cookie(&cookie));
    assert_eq!(json(&response)["isAuthenticated"], true);
}

#[test]
fn never_re_stamps_the_apps_session_cookie_in_shared_mode() {
    let fixture = fixture_with(Duration::from_secs(1));
    let shared = Arc::new(MemorySessionStore::new());
    let app_session =
        run(shared.create(SessionData::new(TokenBundle::new(""), SystemTime::now()))).unwrap();
    let bff = fixture
        .bff_with_store(shared)
        .session_mode(SessionMode::Shared)
        .session_max_age(Duration::from_secs(60))
        .refresh_skew(Duration::from_secs(60))
        .cookie(cookie(None, Some("session_id")))
        .build()
        .unwrap();
    let app = App::new(bff);
    let pair = format!("session_id={app_session}");

    let callback =
        app.complete_login_with(&fixture, "/auth/login", |request| request.cookie(&pair));
    assert_eq!(
        cookie_value(&callback, "session_id"),
        None,
        "the callback must not replace the attributes the app chose"
    );

    let refreshed = app.send(Req::get("/api/me").cookie(&pair).header("x-csrf", "1"));
    assert_eq!(refreshed.status(), StatusCode::OK);
    assert!(
        set_cookies(&refreshed).is_empty(),
        "the refresh re-stamp must not replace them either"
    );
}

#[test]
fn mints_an_ephemeral_cookie_in_shared_mode_leaving_the_lifetime_to_the_app() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .session_mode(SessionMode::Shared)
        .cookie(cookie(None, Some("session_id")))
        .build()
        .unwrap();
    let app = App::new(bff);
    let response = app.complete_login(&fixture);

    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(cookie_value(&response, "session_id").is_some());
    let session_cookie = set_cookies(&response)
        .into_iter()
        .find(|line| line.starts_with("session_id=") && !line.starts_with("session_id=;"))
        .expect("the BFF wrote the session cookie");
    assert!(
        !session_cookie.to_ascii_lowercase().contains("max-age"),
        "the app owns the lifetime: {session_cookie}"
    );
}

#[test]
fn uses_an_explicit_cookie_max_age_for_the_cookie_it_mints_in_shared_mode() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .session_mode(SessionMode::Shared)
        .cookie(cookie(
            Some(CookieMaxAge::Duration(Duration::from_secs(60))),
            Some("session_id"),
        ))
        .build()
        .unwrap();
    let app = App::new(bff);
    let response = app.complete_login(&fixture);
    assert!(cookie_value(&response, "session_id").is_some());
    let all = set_cookies(&response).join(", ");
    assert!(
        all.contains("Max-Age=60;") || all.ends_with("Max-Age=60") || all.contains("Max-Age=60,"),
        "{all}"
    );
}

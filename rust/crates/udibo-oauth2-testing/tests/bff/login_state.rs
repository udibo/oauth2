//! `describe("login-state binding")`, `describe("cache headers")` and
//! `describe("session store swap")`.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http::StatusCode;
use http::header::{CACHE_CONTROL, LOCATION, VARY};
use udibo_oauth2::bff::{
    Bff, EncryptedCookieSessionStore, MemoryAuthRequestStorageFactory, MemorySessionStore,
    SessionData, SessionMode, SessionStore,
};
use udibo_oauth2::client::TokenBundle;

use crate::{
    App, ISSUER, Req, SESSION, cookie_value, fixture, header, jar, json, run, set_cookies,
    thread_spawn,
};

fn login_state_cookie(app: &App, response: &udibo_oauth2::Response) -> String {
    let prefix = format!("{}=", app.bff.login_state_cookie_name());
    set_cookies(response)
        .into_iter()
        .find(|cookie| cookie.starts_with(&prefix))
        .unwrap()
}

#[test]
fn binds_the_state_to_the_browser_with_an_http_only_same_site_lax_cookie_carrying_a_max_age() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());

    let response = app.get("/auth/login");

    let cookie = login_state_cookie(&app, &response);
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Lax"), "{cookie}");
    assert!(cookie.contains("Max-Age=600"), "{cookie}");
    assert!(cookie.contains("Path=/"), "{cookie}");
}

#[test]
fn names_the_login_state_cookie_host_prefixed_and_marks_it_secure_by_default() {
    let fixture = fixture();
    let bff = Bff::builder(
        fixture.client.clone(),
        Arc::new(MemorySessionStore::new()),
        Arc::new(MemoryAuthRequestStorageFactory::new()),
    )
    .spawn(thread_spawn())
    .build()
    .unwrap();

    assert_eq!(bff.login_state_cookie_name(), "__Host-oauth2_login_state");
}

#[test]
fn honors_login_state_ttl_as_the_login_state_cookies_max_age() {
    let fixture = fixture();
    let app = App::new(
        fixture
            .bff()
            .login_state_ttl(Duration::from_secs(90))
            .build()
            .unwrap(),
    );

    let response = app.get("/auth/login");

    assert!(set_cookies(&response).join("\n").contains("Max-Age=90"));
}

#[test]
fn rejects_a_callback_whose_browser_carries_no_login_state_cookie() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let begun = app.begin_login(&fixture, "/auth/login");

    let response = app.get(&begun.callback_path);

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(&response)["error"], "invalid_request");
    assert_eq!(cookie_value(&response, SESSION), None);
}

#[test]
fn rejects_a_callback_whose_login_state_cookie_is_for_a_different_browsers_sign_in() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let attacker = app.begin_login(&fixture, "/auth/login");
    let victim = app.begin_login(&fixture, "/auth/login");

    let response = app.send(Req::get(&attacker.callback_path).cookies(&victim.cookies));

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(&response)["error"], "invalid_request");
    assert_eq!(
        cookie_value(&response, SESSION),
        None,
        "a login the victim's browser never started must not open a session"
    );
}

#[test]
fn attaches_nothing_to_an_existing_shared_session_when_the_state_is_unvouched() {
    let fixture = fixture();
    let store = Arc::new(MemorySessionStore::new());
    let app_session =
        run(store.create(SessionData::new(TokenBundle::new(""), SystemTime::now()))).unwrap();
    let mut cookie = crate::insecure_cookie();
    cookie.cookie.name = Some("session_id".to_owned());
    let app = App::new(
        fixture
            .bff_with_store(store.clone())
            .session_mode(SessionMode::Shared)
            .cookie(cookie)
            .build()
            .unwrap(),
    );
    let attacker = app.begin_login(&fixture, "/auth/login");

    let response =
        app.send(Req::get(&attacker.callback_path).cookie(&format!("session_id={app_session}")));

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let stored = run(store.read(&app_session)).unwrap().unwrap();
    assert_eq!(
        stored.tokens.access_token.expose_secret(),
        "",
        "the attacker's grant must never land on the victim's session row"
    );
}

#[test]
fn clears_the_login_state_cookie_once_the_callback_completes() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());

    let response = app.complete_login(&fixture);

    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(login_state_cookie(&app, &response).contains("Max-Age=0"));
}

#[test]
fn refuses_to_replay_a_state_the_callback_already_consumed() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let begun = app.begin_login(&fixture, "/auth/login");
    let first = app.send(Req::get(&begun.callback_path).cookies(&begun.cookies));
    assert_eq!(first.status(), StatusCode::FOUND);

    let replay = app.send(Req::get(&begun.callback_path).cookies(&jar(&first)));

    assert_eq!(replay.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(&replay)["error"], "invalid_request");
}

#[test]
fn keeps_sign_ins_started_in_several_tabs_completable() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let first_tab = app.begin_login(&fixture, "/auth/login?return_to=/first");
    let second_tab =
        app.send(Req::get("/auth/login?return_to=/second").cookies(&first_tab.cookies));
    let second_callback = fixture.authorize(&header(&second_tab, LOCATION).unwrap());

    let second = app
        .send(Req::get(second_callback.strip_prefix(ISSUER).unwrap()).cookies(&jar(&second_tab)));
    assert_eq!(header(&second, LOCATION).as_deref(), Some("/second"));

    let first = app.send(Req::get(&first_tab.callback_path).cookies(&jar(&second)));
    assert_eq!(
        header(&first, LOCATION).as_deref(),
        Some("/first"),
        "the tab that started first must still be able to finish"
    );
}

#[test]
fn marks_every_auth_route_no_store_and_vary_cookie() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let cookie = app.login_cookie(&fixture);

    let responses = [
        ("login", app.get("/auth/login")),
        ("callback", app.get("/auth/callback")),
        (
            "session",
            app.send(Req::get("/auth/session").cookie(&cookie)),
        ),
        (
            "logout",
            app.send(
                Req::get("/auth/logout")
                    .cookie(&cookie)
                    .header("sec-fetch-site", "same-origin"),
            ),
        ),
    ];

    for (route, response) in responses {
        assert_eq!(
            header(&response, CACHE_CONTROL).as_deref(),
            Some("no-store"),
            "{route} must not be cached"
        );
        assert_eq!(
            header(&response, VARY).as_deref(),
            Some("Cookie"),
            "{route}"
        );
    }
}

#[test]
fn is_usable_as_a_drop_in_for_memory_session_store() {
    let fixture = fixture();
    let mut secret = vec![0u8; 32];
    udibo_oauth2::crypto::fill_random(&mut secret);
    let store = EncryptedCookieSessionStore::builder(secret)
        .build()
        .unwrap();
    let app = App::new(fixture.bff_with_store(Arc::new(store)).build().unwrap());

    let probe = app.send(Req::get("/auth/session").cookie(&app.login_cookie(&fixture)));

    assert_eq!(json(&probe)["isAuthenticated"], true);
}

//! `describe("CSRF protection")`. The `protect()` and `proxy()` cases run
//! with the proxy slice; a bare `false` for an option is a type error.

use http::StatusCode;
use http::header::SET_COOKIE;
use serde_json::{Map, Value, json};
use udibo_oauth2::bff::{Bff, CsrfOptions};
use udibo_oauth2::client::TokenBundle;
use udibo_oauth2_testing::bff::{
    TestSession, create_test_session, force_token_expiry, read_test_session,
};

use crate::{App, Req, SESSION, Setup, body_text, cookie_value, fixture, json, run};

fn csrf_app() -> App {
    App::new(fixture().csrf_bff().build().unwrap())
}

fn proxied_csrf_app() -> App {
    let fixture = fixture();
    let client = fixture.proxied_client(Some("https://app.example/auth/callback"));
    App::new(
        fixture
            .setup(Setup {
                client: Some(client),
                csrf: true,
                ..Setup::default()
            })
            .build()
            .unwrap(),
    )
}

fn seed_session(bff: &Bff) -> String {
    let mut user = Map::new();
    user.insert("sub".to_owned(), Value::from("user-1"));
    run(create_test_session(bff, TestSession::new().with_user(user))).unwrap()
}

fn token_session(bff: &Bff, access_token: &str) -> String {
    run(create_test_session(
        bff,
        TestSession::new().with_tokens(TokenBundle::new(access_token)),
    ))
    .unwrap()
}

fn live(bff: &Bff, cookie: &str) -> bool {
    run(read_test_session(bff, cookie)).unwrap().is_some()
}

#[test]
fn completes_the_callback_without_the_csrf_header() {
    let fixture = fixture();
    let app = App::new(fixture.csrf_bff().build().unwrap());
    let callback = app.complete_login(&fixture);
    assert_eq!(callback.status(), StatusCode::FOUND);

    let cookie = format!("{SESSION}={}", cookie_value(&callback, SESSION).unwrap());
    assert!(live(&app.bff, &cookie));
    let response = app.send(
        Req::get("/auth/session")
            .cookie(&cookie)
            .header("x-csrf", "1"),
    );
    assert_eq!(json(&response)["isAuthenticated"], true);
}

#[test]
fn allows_an_anonymous_session_probe() {
    let app = csrf_app();
    let response = app.get("/auth/session");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json(&response)["isAuthenticated"], false);
}

#[test]
fn rejects_a_credentialed_session_probe_without_the_header() {
    let app = csrf_app();
    let cookie = seed_session(&app.bff);
    let response = app.send(Req::get("/auth/session").cookie(&cookie));
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[test]
fn accepts_a_credentialed_session_probe_with_the_header() {
    let app = csrf_app();
    let cookie = seed_session(&app.bff);
    let response = app.send(
        Req::get("/auth/session")
            .cookie(&cookie)
            .header("x-csrf", "1"),
    );
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(json(&response)["isAuthenticated"], true);
}

#[test]
fn enriches_the_authenticated_payload_with_session_expires_in_and_logout_url() {
    let app = csrf_app();
    let cookie = seed_session(&app.bff);
    let body = json(
        &app.send(
            Req::get("/auth/session")
                .cookie(&cookie)
                .header("x-csrf", "1"),
        ),
    );
    assert_eq!(body["isAuthenticated"], true);
    assert_eq!(body["logoutUrl"], "/auth/logout");
    assert!(body["sessionExpiresIn"].as_f64().unwrap() >= 0.0);
    assert!(body.get("tokens").is_none());
    assert!(body.get("accessToken").is_none());
}

#[test]
fn keeps_the_anonymous_payload_minimal() {
    let app = csrf_app();
    assert_eq!(
        json(&app.get("/auth/session")),
        json!({ "isAuthenticated": false, "user": null })
    );
}

#[test]
fn rejects_post_logout_without_the_header_and_keeps_the_session() {
    let app = csrf_app();
    let cookie = seed_session(&app.bff);
    let response = app.send(Req::post("/auth/logout").cookie(&cookie));
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(live(&app.bff, &cookie));
}

#[test]
fn accepts_post_logout_with_the_header() {
    let app = csrf_app();
    let cookie = seed_session(&app.bff);
    let response = app.send(
        Req::post("/auth/logout")
            .cookie(&cookie)
            .header("x-csrf", "1"),
    );
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert!(!live(&app.bff, &cookie));
}

fn logout_with(app: &App, target: &str, headers: &[(&str, &str)]) -> (StatusCode, String) {
    let cookie = seed_session(&app.bff);
    let mut request = Req::get(target).cookie(&cookie);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    (app.send(request).status(), cookie)
}

#[test]
fn rejects_a_cross_origin_get_logout() {
    let app = csrf_app();
    let (status, cookie) = logout_with(
        &app,
        "http://localhost/auth/logout",
        &[("origin", "https://evil.example")],
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(live(&app.bff, &cookie));
}

#[test]
fn allows_a_same_origin_get_logout_via_the_origin_fallback() {
    let app = csrf_app();
    let (status, _) = logout_with(
        &app,
        "http://localhost/auth/logout",
        &[("origin", "http://localhost")],
    );
    assert_eq!(status, StatusCode::FOUND);
}

#[test]
fn accepts_the_configured_redirect_uris_https_origin_on_a_get_logout_a_tls_proxy_forwarded() {
    let app = proxied_csrf_app();
    let (status, _) = logout_with(
        &app,
        "http://app.example/auth/logout",
        &[("origin", "https://app.example")],
    );
    assert_eq!(status, StatusCode::FOUND);
}

#[test]
fn still_rejects_a_foreign_origin_on_a_get_logout_behind_a_tls_proxy() {
    let app = proxied_csrf_app();
    let (status, cookie) = logout_with(
        &app,
        "http://app.example/auth/logout",
        &[("origin", "https://evil.example")],
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(live(&app.bff, &cookie));
}

#[test]
fn accepts_the_configured_redirect_uris_https_origin_as_a_referer_behind_a_tls_proxy() {
    let app = proxied_csrf_app();
    let (status, cookie) = logout_with(
        &app,
        "http://app.example/auth/logout",
        &[("referer", "https://app.example/dashboard")],
    );
    assert_eq!(status, StatusCode::FOUND);
    assert!(!live(&app.bff, &cookie));
}

#[test]
fn rejects_a_get_logout_whose_origin_or_referer_only_begins_with_a_trusted_origin() {
    let app = proxied_csrf_app();
    for (name, value) in [
        ("origin", "https://app.example.evil.example"),
        ("origin", "http://app.example.evil.example"),
        ("origin", "https://app.example:8443"),
        ("referer", "https://app.example.evil.example/dashboard"),
        ("referer", "http://app.example@evil.example/dashboard"),
    ] {
        let (status, cookie) =
            logout_with(&app, "http://app.example/auth/logout", &[(name, value)]);
        assert_eq!(status, StatusCode::FORBIDDEN, "{name}: {value}");
        assert!(live(&app.bff, &cookie));
    }
}

#[test]
fn allows_a_same_origin_get_logout_via_the_referer_fallback() {
    let app = csrf_app();
    let (status, _) = logout_with(
        &app,
        "http://localhost/auth/logout",
        &[("referer", "http://localhost/dashboard")],
    );
    assert_eq!(status, StatusCode::FOUND);
}

#[test]
fn rejects_a_get_logout_carrying_no_sec_fetch_site_origin_or_referer() {
    let app = csrf_app();
    let (status, cookie) = logout_with(&app, "http://localhost/auth/logout", &[]);
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(live(&app.bff, &cookie));
}

#[test]
fn allows_get_logout_with_sec_fetch_site_same_origin() {
    let app = csrf_app();
    let (status, _) = logout_with(
        &app,
        "http://localhost/auth/logout",
        &[("sec-fetch-site", "same-origin")],
    );
    assert_eq!(status, StatusCode::FOUND);
}

#[test]
fn allows_get_logout_with_sec_fetch_site_none() {
    let app = csrf_app();
    let (status, _) = logout_with(
        &app,
        "http://localhost/auth/logout",
        &[("sec-fetch-site", "none")],
    );
    assert_eq!(status, StatusCode::FOUND);
}

#[test]
fn rejects_get_logout_with_sec_fetch_site_cross_site_or_same_site() {
    let app = csrf_app();
    for site in ["cross-site", "same-site"] {
        let (status, cookie) = logout_with(
            &app,
            "http://localhost/auth/logout",
            &[("sec-fetch-site", site)],
        );
        assert_eq!(status, StatusCode::FORBIDDEN, "{site} should be rejected");
        assert!(
            live(&app.bff, &cookie),
            "{site} must not destroy the session"
        );
    }
}

#[test]
fn lets_sec_fetch_site_override_a_matching_origin() {
    let app = csrf_app();
    let (status, cookie) = logout_with(
        &app,
        "http://localhost/auth/logout",
        &[
            ("origin", "http://localhost"),
            ("sec-fetch-site", "cross-site"),
        ],
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(live(&app.bff, &cookie));
}

#[test]
fn rejects_an_unrecognized_sec_fetch_site_value() {
    let app = csrf_app();
    let (status, cookie) = logout_with(
        &app,
        "http://localhost/auth/logout",
        &[("sec-fetch-site", "Same-Origin")],
    );
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(live(&app.bff, &cookie));
}

#[test]
fn leaves_an_anonymous_get_logout_unguarded() {
    let app = csrf_app();
    assert_eq!(
        app.get("http://localhost/auth/logout").status(),
        StatusCode::FOUND
    );
}

#[test]
fn attach_token_rejects_the_cookie_path_without_the_header_and_attaches_nothing() {
    let app = csrf_app();
    let cookie = token_session(&app.bff, "session-token");
    let denied = app.send(Req::get("/api/echo").cookie(&cookie));
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(app.api_calls(), 0);

    let allowed = app.send(Req::get("/api/echo").cookie(&cookie).header("x-csrf", "1"));
    assert_eq!(allowed.status(), StatusCode::OK);
    assert_eq!(body_text(&allowed), "Bearer session-token");
}

#[test]
fn attach_token_leaves_an_inbound_bearer_in_place() {
    let app = csrf_app();
    let cookie = token_session(&app.bff, "session-token");
    let response = app.send(
        Req::get("/api/echo")
            .cookie(&cookie)
            .header("authorization", "Bearer inbound-token"),
    );
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(&response), "Bearer inbound-token");
}

#[test]
fn attach_token_does_not_refresh_or_rotate_the_session_for_a_request_carrying_a_bearer() {
    let app = csrf_app();
    let seeded = run(create_test_session(
        &app.bff,
        TestSession::new()
            .with_tokens(TokenBundle::new("session-token"))
            .with_refresh_token("unknown-refresh-token"),
    ))
    .unwrap();
    let cookie = run(force_token_expiry(&app.bff, &seeded, None)).unwrap();
    let before = run(read_test_session(&app.bff, &cookie)).unwrap();
    let response = app.send(
        Req::get("/api/echo")
            .cookie(&cookie)
            .header("authorization", "Bearer inbound-token"),
    );
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get(SET_COOKIE).is_none());
    assert_eq!(
        format!("{:?}", run(read_test_session(&app.bff, &cookie)).unwrap()),
        format!("{before:?}")
    );
}

#[test]
fn supports_a_custom_header_name_and_value() {
    let fixture = fixture();
    let app = App::new(
        fixture
            .csrf_bff()
            .csrf(CsrfOptions {
                enabled: true,
                header_name: "X-Token-Handler".to_owned(),
                header_value: Some("v1".to_owned()),
            })
            .build()
            .unwrap(),
    );
    let cookie = seed_session(&app.bff);
    let bad = app.send(
        Req::get("/auth/session")
            .cookie(&cookie)
            .header("x-token-handler", "no"),
    );
    assert_eq!(bad.status(), StatusCode::FORBIDDEN);
    let ok = app.send(
        Req::get("/auth/session")
            .cookie(&cookie)
            .header("x-token-handler", "v1"),
    );
    assert_eq!(ok.status(), StatusCode::OK);
}

#[test]
fn a_disabled_csrf_check_lets_a_credentialed_probe_through() {
    let app = App::new(fixture().bff().build().unwrap());
    let cookie = seed_session(&app.bff);
    let response = app.send(Req::get("/auth/session").cookie(&cookie));
    assert_eq!(response.status(), StatusCode::OK);
}

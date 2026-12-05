//! `describe("logout handler")`, `describe("routes mounting")` and
//! `describe("path validation")`. [`App`] mounts the routes with the axum
//! adapter's `BffRoutes::mount`, in place of `app.route(basePath,
//! bff.routes())`.

use http::StatusCode;
use http::header::{LOCATION, SET_COOKIE};
use serde_json::{Map, Value, json};
use udibo_oauth2::bff::{Bff, BffConfigError, BffPaths};
use udibo_oauth2_testing::bff::{TestSession, create_test_session, read_test_session};

use crate::{App, Fixture, Req, fixture, header, json, run};

fn signed_in(bff: &Bff) -> String {
    let mut user = Map::new();
    user.insert("sub".to_owned(), Value::from("user-1"));
    run(create_test_session(
        bff,
        TestSession::default().with_user(user),
    ))
    .unwrap()
}

fn expect_signed_out(app: &App, cookie: &str) {
    assert!(run(read_test_session(&app.bff, cookie)).unwrap().is_none());
    let probe = app.send(Req::get("/auth/session").cookie(cookie));
    assert_eq!(
        json(&probe),
        json!({ "isAuthenticated": false, "user": null })
    );
}

fn clears_the_session_cookie(response: &udibo_oauth2::Response) -> bool {
    response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .any(|value| value.to_str().unwrap().contains("oauth2_session="))
}

#[test]
fn destroys_the_session_clears_the_cookie_and_redirects() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let cookie = signed_in(&app.bff);

    let response = app.send(Req::post("/auth/logout").cookie(&cookie));
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(header(&response, LOCATION).as_deref(), Some("/home"));
    assert!(clears_the_session_cookie(&response));
    expect_signed_out(&app, &cookie);
}

#[test]
fn is_reachable_via_get_and_clears_the_session() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    let cookie = signed_in(&app.bff);

    let response = app.send(Req::get("/auth/logout").cookie(&cookie));
    assert_eq!(response.status(), StatusCode::FOUND);
    assert!(clears_the_session_cookie(&response));
    expect_signed_out(&app, &cookie);
}

#[test]
fn redirects_to_default_return_to_for_a_return_to_past_max_return_to_length() {
    let fixture = fixture();
    let app = App::new(
        fixture
            .bff()
            .max_return_to_length(Some(10))
            .build()
            .unwrap(),
    );

    let response = app.get("/auth/logout?return_to=/dashboard/x");
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(header(&response, LOCATION).as_deref(), Some("/home"));
}

#[test]
fn ignores_an_external_return_to() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());
    for evil in [
        "https://evil.example/x",
        "//evil.example",
        "/\\evil.example",
    ] {
        let encoded: String = url::form_urlencoded::byte_serialize(evil.as_bytes()).collect();
        let response = app.get(&format!("/auth/logout?return_to={encoded}"));
        assert_eq!(response.status(), StatusCode::FOUND, "{evil}");
        assert_eq!(
            header(&response, LOCATION).as_deref(),
            Some("/home"),
            "{evil}"
        );
    }
}

fn with_paths(fixture: &Fixture, paths: BffPaths) -> Result<Bff, BffConfigError> {
    fixture.bff().paths(paths).build()
}

fn status(app: &App, target: &str) -> StatusCode {
    app.get(target).status()
}

#[test]
fn registers_under_the_default_auth_base() {
    let fixture = fixture();
    let app = App::new(fixture.bff().build().unwrap());

    assert_eq!(app.bff.paths().base_path, "/auth");
    assert_eq!(status(&app, "/auth/session"), StatusCode::OK);
    assert_eq!(status(&app, "/session"), StatusCode::NOT_FOUND);
}

#[test]
fn registers_under_a_configured_base_path() {
    let fixture = fixture();
    let app = App::new(
        with_paths(
            &fixture,
            BffPaths {
                base_path: "/session".to_owned(),
                login: "/session/login".to_owned(),
                callback: "/session/callback".to_owned(),
                logout: "/session/logout".to_owned(),
                session: "/session/whoami".to_owned(),
                backchannel: "/session/backchannel".to_owned(),
            },
        )
        .unwrap(),
    );

    assert_eq!(app.bff.paths().base_path, "/session");
    assert_eq!(status(&app, "/session/whoami"), StatusCode::OK);
    assert_eq!(
        status(&app, "/session/session/whoami"),
        StatusCode::NOT_FOUND
    );
}

#[test]
fn mounts_the_configured_paths_verbatim_when_base_path_is_empty() {
    let fixture = fixture();
    let app = App::new(
        with_paths(
            &fixture,
            BffPaths {
                base_path: String::new(),
                ..BffPaths::default()
            },
        )
        .unwrap(),
    );

    assert_eq!(app.bff.paths().base_path, "");
    assert_eq!(status(&app, "/auth/session"), StatusCode::OK);
    assert_eq!(status(&app, "/session"), StatusCode::NOT_FOUND);
}

#[test]
fn ignores_a_trailing_slash_on_base_path_instead_of_double_prefixing() {
    let fixture = fixture();
    let app = App::new(
        with_paths(
            &fixture,
            BffPaths {
                base_path: "/auth/".to_owned(),
                ..BffPaths::default()
            },
        )
        .unwrap(),
    );

    assert_eq!(app.bff.paths().base_path, "/auth");
    assert_eq!(status(&app, "/auth/session"), StatusCode::OK);
    assert_eq!(status(&app, "/auth/auth/session"), StatusCode::NOT_FOUND);
}

fn stray(fixture: &Fixture, paths: BffPaths) -> String {
    with_paths(fixture, paths).err().unwrap().to_string()
}

#[test]
fn rejects_a_path_that_falls_outside_a_non_empty_base_path() {
    let fixture = fixture();
    let message = stray(
        &fixture,
        BffPaths {
            base_path: "/session".to_owned(),
            login: "/session/login".to_owned(),
            callback: "/session/callback".to_owned(),
            logout: "/session/logout".to_owned(),
            session: "/whoami".to_owned(),
            backchannel: "/session/backchannel".to_owned(),
        },
    );
    assert!(message.contains(r#"session ("/whoami")"#), "{message}");
    assert!(message.contains(r#"base_path "/session""#), "{message}");
}

#[test]
fn rejects_a_path_equal_to_base_path() {
    let fixture = fixture();
    let message = stray(
        &fixture,
        BffPaths {
            session: "/auth".to_owned(),
            ..BffPaths::default()
        },
    );
    assert!(message.contains(r#"session ("/auth")"#), "{message}");
}

#[test]
fn ignores_the_backchannel_path_while_back_channel_logout_is_off() {
    let fixture = fixture();
    let app = App::new(
        with_paths(
            &fixture,
            BffPaths {
                backchannel: "/elsewhere".to_owned(),
                ..BffPaths::default()
            },
        )
        .unwrap(),
    );

    assert_eq!(status(&app, "/auth/session"), StatusCode::OK);
    assert!(!app.bff.has_backchannel_logout());
    assert_eq!(
        app.send(Req::post("/elsewhere")).status(),
        StatusCode::NOT_FOUND
    );
}

#[test]
fn checks_the_backchannel_path_once_back_channel_logout_is_on() {
    let fixture = fixture();
    let message = fixture
        .bff()
        .backchannel_logout(crate::attach_token::verifier(Some("u1"), None))
        .paths(BffPaths {
            backchannel: "/elsewhere".to_owned(),
            ..BffPaths::default()
        })
        .build()
        .err()
        .unwrap()
        .to_string();
    assert!(
        message.contains(r#"backchannel ("/elsewhere")"#),
        "{message}"
    );
}

/// Rust only: axum panics when mounting a relative path or two routes at
/// one path, so `build()` refuses what Hono would mount silently.
fn path_problem(fixture: &Fixture, paths: BffPaths) -> String {
    match with_paths(fixture, paths) {
        Err(error @ BffConfigError::Path { .. }) => error.to_string(),
        Err(other) => panic!("expected a path error, got {other}"),
        Ok(_) => panic!("expected a path error"),
    }
}

#[test]
fn refuses_a_base_path_without_a_leading_slash() {
    let message = path_problem(
        &fixture(),
        BffPaths {
            base_path: "auth".to_owned(),
            ..BffPaths::default()
        },
    );
    assert!(message.contains("base_path"), "{message}");
}

#[test]
fn refuses_a_route_path_without_a_leading_slash() {
    let message = path_problem(
        &fixture(),
        BffPaths {
            base_path: String::new(),
            login: "login".to_owned(),
            ..BffPaths::default()
        },
    );
    assert!(message.contains("login"), "{message}");
}

#[test]
fn refuses_two_routes_at_one_path() {
    let message = path_problem(
        &fixture(),
        BffPaths {
            session: "/auth/login".to_owned(),
            ..BffPaths::default()
        },
    );
    assert!(message.contains("session repeats"), "{message}");
}

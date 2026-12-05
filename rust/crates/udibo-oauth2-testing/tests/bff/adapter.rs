//! What the axum adapter adds around the handlers: every route refuses a
//! target naming another host than its `Host` header, as the crate's other
//! adapters do. TypeScript's routes do not check; `rust/PORTING.md` records
//! the difference.

use http::StatusCode;

use crate::{App, Req, fixture};

#[test]
fn refuses_a_target_naming_another_host_than_host_on_every_route() {
    let app = App::new(fixture().bff().build().unwrap());
    for path in [
        "/auth/login",
        "/auth/callback?code=c&state=s",
        "/auth/logout",
        "/auth/session",
    ] {
        let response =
            app.send(Req::get(&format!("http://localhost{path}")).header("host", "evil.test"));
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
    }
    assert!(app.errors().is_empty());
}

#[test]
fn answers_a_route_whose_target_matches_host() {
    let app = App::new(fixture().bff().build().unwrap());
    let response = app.send(Req::get("http://localhost/auth/session").header("host", "localhost"));
    assert_eq!(response.status(), StatusCode::OK);
}

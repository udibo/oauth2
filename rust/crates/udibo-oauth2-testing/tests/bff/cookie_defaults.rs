//! `describe("cookie defaults (IETF BCP)")`.

use std::time::Duration;

use udibo_oauth2::bff::{
    Bff, BffBuilder, BffConfigError, BffCookieOptions, CookieMaxAge, CookieOptions, SameSite,
};

use crate::{App, Fixture, fixture, set_cookies};

/// The BFF a test builds with no insecure-cookie override.
fn plain(fixture: &Fixture, cookie: CookieOptions) -> BffBuilder {
    fixture.bff().default_return_to("/").cookie(
        BffCookieOptions::default()
            .with_cookie(cookie)
            .with_http_only(None),
    )
}

fn set_cookie_after_login(fixture: &Fixture, bff: Bff) -> String {
    let app = App::new(bff);
    set_cookies(&app.complete_login(fixture)).join(", ")
}

fn has_unprefixed_session(set_cookie: &str) -> bool {
    set_cookie.starts_with("oauth2_session=")
        || set_cookie
            .match_indices("oauth2_session=")
            .any(|(at, _)| !set_cookie[..at].ends_with('-'))
}

fn refused(fixture: &Fixture, cookie: CookieOptions) -> String {
    let error = plain(fixture, cookie).build().unwrap_err();
    assert!(matches!(error, BffConfigError::Cookie(_)), "{error:?}");
    error.to_string()
}

#[test]
fn defaults_to_host_prefix_same_site_lax_secure_and_path_root_when_secure() {
    let fixture = fixture();
    let bff = plain(&fixture, CookieOptions::default()).build().unwrap();
    let set_cookie = set_cookie_after_login(&fixture, bff);
    assert!(
        set_cookie.contains("__Host-oauth2_session="),
        "{set_cookie}"
    );
    assert!(set_cookie.contains("SameSite=Lax"));
    assert!(set_cookie.contains("Secure"));
    assert!(set_cookie.contains("Path=/"));
    assert!(set_cookie.contains("HttpOnly"));
}

#[test]
fn drops_the_host_prefix_when_secure_is_disabled() {
    let fixture = fixture();
    let set_cookie = set_cookie_after_login(&fixture, fixture.bff().build().unwrap());
    assert!(!set_cookie.contains("__Host-"), "{set_cookie}");
    assert!(has_unprefixed_session(&set_cookie));
}

#[test]
fn honors_an_explicit_name_and_same_site_override() {
    let fixture = fixture();
    let bff = plain(
        &fixture,
        CookieOptions::default()
            .with_name(Some("sess".to_owned()))
            .with_same_site(Some(SameSite::Lax))
            .with_secure(Some(true)),
    )
    .build()
    .unwrap();
    let set_cookie = set_cookie_after_login(&fixture, bff);
    assert!(set_cookie.contains("sess="), "{set_cookie}");
    assert!(set_cookie.contains("SameSite=Lax"));
}

#[test]
fn drops_the_host_prefix_when_a_domain_is_set_without_a_name() {
    let fixture = fixture();
    let bff = plain(
        &fixture,
        CookieOptions::default().with_domain(Some("example.com".to_owned())),
    )
    .build()
    .unwrap();
    assert_eq!(bff.cookie_name(), "oauth2_session");
}

#[test]
fn drops_the_host_prefix_when_the_path_is_not_root_without_a_name() {
    let fixture = fixture();
    let bff = plain(
        &fixture,
        CookieOptions::default().with_path(Some("/app".to_owned())),
    )
    .build()
    .unwrap();
    assert_eq!(bff.cookie_name(), "oauth2_session");
}

#[test]
fn emits_a_domain_scoped_cookie_with_no_prefix_for_a_domain_deployment() {
    let fixture = fixture();
    let bff = plain(
        &fixture,
        CookieOptions::default().with_domain(Some("example.com".to_owned())),
    )
    .build()
    .unwrap();
    let set_cookie = set_cookie_after_login(&fixture, bff);
    assert!(!set_cookie.contains("__Host-"), "{set_cookie}");
    assert!(!set_cookie.contains("__Secure-"));
    assert!(has_unprefixed_session(&set_cookie));
    assert!(set_cookie.contains("Domain=example.com"));
    assert!(set_cookie.contains("Secure"));
}

#[test]
fn keeps_the_host_prefix_when_only_same_site_and_max_age_are_customized() {
    let fixture = fixture();
    let bff = fixture
        .bff()
        .default_return_to("/")
        .session_max_age(Duration::from_secs(3600))
        .cookie(
            BffCookieOptions::default()
                .with_cookie(CookieOptions::default().with_same_site(Some(SameSite::Lax)))
                .with_max_age(Some(CookieMaxAge::Duration(Duration::from_secs(3600)))),
        )
        .build()
        .unwrap();
    assert_eq!(bff.cookie_name(), "__Host-oauth2_session");
}

#[test]
fn refuses_an_explicit_host_name_combined_with_a_domain() {
    let message = refused(
        &fixture(),
        CookieOptions::default()
            .with_name(Some("__Host-sess".to_owned()))
            .with_domain(Some("example.com".to_owned())),
    );
    assert!(
        message.contains("cookie domain is \"example.com\""),
        "{message}"
    );
}

#[test]
fn refuses_an_explicit_host_name_combined_with_a_path_other_than_root() {
    let message = refused(
        &fixture(),
        CookieOptions::default()
            .with_name(Some("__Host-sess".to_owned()))
            .with_path(Some("/app".to_owned())),
    );
    assert!(message.contains("cookie path is \"/app\""), "{message}");
}

#[test]
fn refuses_an_explicit_host_name_combined_with_secure_off() {
    let message = refused(
        &fixture(),
        CookieOptions::default()
            .with_name(Some("__Host-sess".to_owned()))
            .with_secure(Some(false)),
    );
    assert!(message.contains("cookie secure is false"), "{message}");
}

#[test]
fn refuses_an_explicit_secure_name_combined_with_secure_off() {
    let message = refused(
        &fixture(),
        CookieOptions::default()
            .with_name(Some("__Secure-sess".to_owned()))
            .with_secure(Some(false)),
    );
    assert!(message.contains("\"__Secure-\" prefix"), "{message}");
}

#[test]
fn matches_the_prefixes_case_insensitively_as_browsers_do() {
    let message = refused(
        &fixture(),
        CookieOptions::default()
            .with_name(Some("__host-sess".to_owned()))
            .with_domain(Some("example.com".to_owned())),
    );
    assert!(message.contains("\"__Host-\" prefix"), "{message}");
}

#[test]
fn accepts_an_explicit_host_name_when_every_attribute_satisfies_it() {
    let fixture = fixture();
    let bff = plain(
        &fixture,
        CookieOptions::default()
            .with_name(Some("__Host-sess".to_owned()))
            .with_secure(Some(true))
            .with_path(Some("/".to_owned())),
    )
    .build()
    .unwrap();
    assert_eq!(bff.cookie_name(), "__Host-sess");
}

#[test]
fn accepts_an_unprefixed_explicit_name_alongside_a_domain() {
    let fixture = fixture();
    let bff = plain(
        &fixture,
        CookieOptions::default()
            .with_name(Some("sess".to_owned()))
            .with_domain(Some("example.com".to_owned())),
    )
    .build()
    .unwrap();
    assert_eq!(bff.cookie_name(), "sess");
}

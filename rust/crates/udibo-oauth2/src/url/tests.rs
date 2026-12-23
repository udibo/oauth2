use super::*;

fn safe(value: Option<&str>) -> &str {
    safe_return_to(value, "/", &SafeReturnToOptions::default())
}

fn safe_with<'a>(value: &'a str, fallback: &'a str, max_length: usize) -> &'a str {
    safe_return_to(Some(value), fallback, &SafeReturnToOptions { max_length })
}

#[test]
fn accepts_single_leading_slash_same_origin_paths() {
    assert_eq!(safe(Some("/dashboard")), "/dashboard");
    assert_eq!(safe(Some("/a/b?c=d#e")), "/a/b?c=d#e");
}

#[test]
fn rejects_absolute_protocol_relative_and_backslash_urls() {
    for value in [
        "https://evil.com",
        "http://evil.com/path",
        "//evil.com",
        "/\\evil.com",
    ] {
        assert_eq!(safe(Some(value)), "/", "{value:?}");
    }
}

#[test]
fn rejects_a_protocol_relative_url_naming_the_resolution_host() {
    for value in [
        "//safe-return-to.invalid",
        "//SAFE-RETURN-TO.INVALID/next",
        "/\\safe-return-to.invalid",
    ] {
        assert_eq!(safe(Some(value)), "/", "{value:?}");
    }
}

#[test]
fn rejects_missing_and_non_path_values() {
    assert_eq!(safe(None), "/");
    assert_eq!(safe(Some("")), "/");
    assert_eq!(safe(Some("relative/path")), "/");
}

#[test]
fn falls_back_for_a_value_longer_than_2048_by_default() {
    let at_limit = format!("/{}", "a".repeat(2047));
    assert_eq!(safe(Some(&at_limit)), at_limit);
    let over = format!("{at_limit}a");
    assert_eq!(
        safe_return_to(Some(&over), "/home", &SafeReturnToOptions::default()),
        "/home"
    );
}

#[test]
fn honours_a_configured_max_length() {
    assert_eq!(safe_with("/abcdef", "/home", 6), "/home");
    assert_eq!(safe_with("/abcde", "/home", 6), "/abcde");
    let long = format!("/{}", "a".repeat(10_000));
    assert_eq!(safe_with(&long, "/", usize::MAX), long);
}

#[test]
fn counts_length_in_utf16_code_units() {
    assert_eq!(safe_with("/é🔑", "/home", 4), "/é🔑");
    assert_eq!(safe_with("/é🔑", "/home", 3), "/home");
}

#[test]
fn uses_the_provided_fallback() {
    let options = SafeReturnToOptions::default();
    assert_eq!(
        safe_return_to(Some("https://evil.com"), "/home", &options),
        "/home"
    );
    assert_eq!(safe_return_to(None, "/home", &options), "/home");
    assert_eq!(safe_return_to(Some("/ok"), "/home", &options), "/ok");
}

#[test]
fn rejects_embedded_control_characters() {
    for character in [
        '\t', '\r', '\n', '\0', '\u{7f}', '\u{0b}', '\u{0c}', '\u{1f}',
    ] {
        for value in [
            format!("/{character}/evil.example"),
            format!("/{character}\\evil.example"),
            format!("/dashboard{character}?a=b"),
        ] {
            assert_eq!(safe(Some(&value)), "/", "{value:?}");
            assert_eq!(
                safe_return_to(Some(&value), "/home", &SafeReturnToOptions::default()),
                "/home",
                "{value:?}"
            );
        }
    }
}

#[test]
fn accepts_percent_encoded_control_characters() {
    for value in [
        "/%09/evil.example",
        "/%0d/evil.example",
        "/%0a/evil.example",
        "/%2F/evil.example",
    ] {
        assert_eq!(safe(Some(value)), value);
    }
}

#[test]
fn returns_unicode_paths_unchanged() {
    assert_eq!(safe(Some("/café")), "/café");
    assert_eq!(safe(Some("/a/b?q=é#é")), "/a/b?q=é#é");
}

#[test]
fn rejects_a_path_that_resolves_to_a_protocol_relative_path() {
    assert_eq!(safe(Some("/..//evil.example")), "/");
}

#[test]
fn rejects_a_value_the_url_parser_cannot_resolve() {
    assert_eq!(safe(Some("//[")), "/");
}

#[test]
fn accepts_a_path_that_only_looks_host_like_on_this_origin() {
    assert_eq!(safe(Some("/@evil.example")), "/@evil.example");
    assert_eq!(safe(Some("/ /evil.example")), "/ /evil.example");
}

fn continuation_options() -> LoginContinuationOptions {
    LoginContinuationOptions {
        authorize_endpoint: Some("/api/oauth2/authorize".to_owned()),
        login_path: "/auth/login".to_owned(),
        default_return_to: "/home".to_owned(),
        ..LoginContinuationOptions::default()
    }
}

#[test]
fn resumes_an_in_flight_authorize_url_unchanged() {
    let url = "/api/oauth2/authorize?response_type=code&state=abc";
    assert_eq!(login_continuation(Some(url), &continuation_options()), url);
}

#[test]
fn matches_the_authorize_path_exactly_not_by_prefix() {
    assert_eq!(
        login_continuation(
            Some("/api/oauth2/authorized-devices"),
            &continuation_options()
        ),
        "/auth/login?return_to=%2Fapi%2Foauth2%2Fauthorized-devices"
    );
}

#[test]
fn starts_a_fresh_login_for_a_normal_path() {
    assert_eq!(
        login_continuation(Some("/dashboard"), &continuation_options()),
        "/auth/login?return_to=%2Fdashboard"
    );
}

#[test]
fn guards_open_redirects_and_falls_back_to_the_default() {
    let options = continuation_options();
    for value in [
        Some("https://evil.example/x"),
        None,
        Some("/\t/evil.example"),
    ] {
        assert_eq!(
            login_continuation(value, &options),
            "/auth/login?return_to=%2Fhome",
            "{value:?}"
        );
    }
}

#[test]
fn works_with_an_absolute_authorize_endpoint() {
    let url = "/oauth2/authorize?x=1";
    let options = LoginContinuationOptions {
        authorize_endpoint: Some("https://idp.example/oauth2/authorize".to_owned()),
        ..LoginContinuationOptions::default()
    };
    assert_eq!(login_continuation(Some(url), &options), url);
}

#[test]
fn falls_back_for_a_return_to_past_max_return_to_length() {
    let short = LoginContinuationOptions {
        max_return_to_length: 5,
        ..continuation_options()
    };
    assert_eq!(
        login_continuation(Some("/dashboard"), &short),
        "/auth/login?return_to=%2Fhome"
    );
    let long = format!("/{}", "a".repeat(2048));
    assert_eq!(
        login_continuation(Some(&long), &continuation_options()),
        "/auth/login?return_to=%2Fhome"
    );
}

#[test]
fn defaults_login_path_and_starts_fresh_without_an_authorize_endpoint() {
    assert_eq!(
        login_continuation(
            Some("/api/oauth2/authorize?x=1"),
            &LoginContinuationOptions::default()
        ),
        "/auth/login?return_to=%2Fapi%2Foauth2%2Fauthorize%3Fx%3D1"
    );
}

#[test]
fn ignores_an_empty_authorize_endpoint() {
    let options = LoginContinuationOptions {
        authorize_endpoint: Some(String::new()),
        ..LoginContinuationOptions::default()
    };
    assert_eq!(
        login_continuation(Some("/"), &options),
        "/auth/login?return_to=%2F"
    );
}

#[test]
fn encodes_like_encode_uri_component() {
    assert_eq!(
        encode_uri_component("/a b?é=~!*'()-_.&#"),
        "%2Fa%20b%3F%C3%A9%3D~!*'()-_.%26%23"
    );
}

#[test]
fn starts_a_fresh_login_when_the_authorize_endpoint_does_not_parse() {
    for endpoint in [
        "http://[",
        "https://256.0.0.1/authorize",
        "https://xn--a/authorize",
    ] {
        let options = LoginContinuationOptions {
            authorize_endpoint: Some(endpoint.to_owned()),
            ..LoginContinuationOptions::default()
        };
        assert_eq!(
            login_continuation(Some("/authorize"), &options),
            "/auth/login?return_to=%2Fauthorize",
            "{endpoint}"
        );
    }
}

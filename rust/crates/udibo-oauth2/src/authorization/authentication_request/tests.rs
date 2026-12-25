use std::time::{Duration, UNIX_EPOCH};

use super::*;

const NOW_SECONDS: u64 = 1_700_000_000;

fn now() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NOW_SECONDS)
}

fn parse(query: &str) -> Result<AuthenticationRequest, OAuth2Error> {
    parse_authentication_request(
        &Form::parse(query.as_bytes()),
        DEFAULT_PROMPT_VALUES_SUPPORTED,
    )
}

fn refused(query: &str) -> String {
    let error = parse(query).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidRequest, "{query}");
    error.exposed_description().to_owned()
}

fn request(prompt: &[&str], max_age: Option<u64>) -> AuthenticationRequest {
    AuthenticationRequest {
        prompt: prompt.iter().map(|value| (*value).to_owned()).collect(),
        max_age,
        ..Default::default()
    }
}

fn at(seconds_ago: i64, reauthenticated: bool) -> AuthenticationOutcome {
    AuthenticationOutcome::new(
        Some(AuthenticationContext {
            auth_time: Some(NOW_SECONDS.saturating_add_signed(-seconds_ago)),
            ..Default::default()
        }),
        reauthenticated,
    )
}

#[test]
fn refuses_prompt_values_the_server_does_not_support_by_default() {
    for prompt in ["select_account", "create", "Login"] {
        assert_eq!(
            refused(&format!("prompt={prompt}")),
            "prompt value not supported"
        );
    }
}

#[test]
fn passes_a_value_listed_in_prompt_values_supported_through() {
    let supported = ["none", "login", "consent", "select_account"];
    let parsed =
        parse_authentication_request(&Form::parse(b"prompt=select_account"), &supported).unwrap();
    assert_eq!(parsed.prompt, ["select_account"]);
}

#[test]
fn still_refuses_select_account_combined_with_none_when_it_is_supported() {
    let supported = ["none", "select_account"];
    let error =
        parse_authentication_request(&Form::parse(b"prompt=select_account+none"), &supported)
            .unwrap_err();
    assert_eq!(
        error.exposed_description(),
        "prompt=none cannot be combined with other prompt values"
    );
}

#[test]
fn refuses_none_combined_with_another_prompt_value() {
    for other in ["login", "consent"] {
        assert_eq!(
            refused(&format!("prompt=none+{other}")),
            "prompt=none cannot be combined with other prompt values"
        );
    }
}

#[test]
fn refuses_a_repeated_control() {
    for (name, first, second) in [
        ("prompt", "login", "none"),
        ("max_age", "60", "60"),
        ("acr_values", "a", "a"),
    ] {
        assert_eq!(
            refused(&format!("{name}={first}&{name}={second}")),
            format!("{name} parameter must not be repeated")
        );
    }
}

#[test]
fn treats_parameters_sent_without_a_value_as_omitted() {
    assert_eq!(
        parse("prompt=&max_age=&acr_values=").unwrap(),
        AuthenticationRequest::default()
    );
}

#[test]
fn refuses_a_max_age_that_is_not_a_non_negative_safe_integer() {
    for value in [
        "-1",
        "1.5",
        "abc",
        "1e3",
        "%2060",
        "9007199254740993",
        "+1",
        "١٢",
    ] {
        assert_eq!(
            refused(&format!("max_age={value}")),
            "max_age must be a non-negative integer",
            "{value}"
        );
    }
}

#[test]
fn reads_max_age_as_a_number() {
    assert_eq!(parse("max_age=0600").unwrap().max_age, Some(600));
    assert_eq!(
        parse("max_age=9007199254740991").unwrap().max_age,
        Some(9_007_199_254_740_991)
    );
}

#[test]
fn keeps_acr_values_in_preference_order_without_repeats() {
    assert_eq!(
        parse("acr_values=urn:b+urn:a++urn:b").unwrap().acr_values,
        ["urn:b", "urn:a"]
    );
    assert_eq!(
        parse("prompt=login+login+consent").unwrap().prompt,
        ["login", "consent"]
    );
}

#[test]
fn accepts_any_authentication_when_no_control_is_requested() {
    assert!(satisfies_authentication_request(
        &request(&[], None),
        &AuthenticationOutcome::default(),
        now()
    ));
}

#[test]
fn ignores_acr_values_which_are_preferences() {
    let mut wants_mfa = request(&[], None);
    wants_mfa.acr_values = vec!["urn:example:mfa".to_owned()];
    let outcome = AuthenticationOutcome::new(
        Some(AuthenticationContext {
            acr: Some("urn:example:pwd".to_owned()),
            ..Default::default()
        }),
        false,
    );
    assert!(satisfies_authentication_request(
        &wants_mfa,
        &outcome,
        now()
    ));
}

#[test]
fn accepts_an_auth_time_exactly_max_age_old_and_refuses_one_a_second_older() {
    assert!(satisfies_authentication_request(
        &request(&[], Some(60)),
        &at(60, false),
        now()
    ));
    assert_eq!(
        authentication_shortfall(&request(&[], Some(60)), &at(61, false), now()),
        Some("the user's last authentication is older than max_age")
    );
}

#[test]
fn accepts_an_auth_time_up_to_a_minute_ahead_of_the_clock() {
    assert!(satisfies_authentication_request(
        &request(&[], Some(300)),
        &at(-60, false),
        now()
    ));
    assert_eq!(
        authentication_shortfall(&request(&[], Some(300)), &at(-61, false), now()),
        Some("the user's authentication time is in the future")
    );
}

#[test]
fn refuses_an_auth_time_recorded_in_milliseconds() {
    let outcome = AuthenticationOutcome::new(
        Some(AuthenticationContext {
            auth_time: Some((NOW_SECONDS - 3_600) * 1000),
            ..Default::default()
        }),
        false,
    );
    assert_eq!(
        authentication_shortfall(&request(&[], Some(300)), &outcome, now()),
        Some("the user's authentication time is in the future")
    );
}

#[test]
fn requires_a_reauthentication_for_prompt_login() {
    assert_eq!(
        authentication_shortfall(&request(&["login"], None), &at(0, false), now()),
        Some("prompt=login requires the user to authenticate again")
    );
    assert!(satisfies_authentication_request(
        &request(&["login"], None),
        &at(0, true),
        now()
    ));
}

#[test]
fn treats_max_age_zero_like_prompt_login() {
    assert_eq!(
        authentication_shortfall(&request(&[], Some(0)), &at(0, false), now()),
        Some("max_age=0 requires the user to authenticate again")
    );
    assert!(satisfies_authentication_request(
        &request(&[], Some(0)),
        &at(5, true),
        now()
    ));
}

#[test]
fn refuses_max_age_without_an_authentication_time_even_after_a_reauthentication() {
    for outcome in [
        AuthenticationOutcome::default(),
        AuthenticationOutcome::new(Some(AuthenticationContext::default()), true),
    ] {
        assert_eq!(
            authentication_shortfall(&request(&[], Some(5)), &outcome, now()),
            Some("max_age requires the time the user authenticated")
        );
    }
}

#[test]
fn refuses_a_reauthentication_whose_auth_time_is_older_than_max_age() {
    assert_eq!(
        authentication_shortfall(&request(&[], Some(60)), &at(120, true), now()),
        Some("the user's last authentication is older than max_age")
    );
}

#[test]
fn reads_a_clock_before_the_epoch_without_panicking() {
    let before = UNIX_EPOCH - Duration::from_millis(1500);
    assert_eq!(epoch_millis(before).div_euclid(1000), -2);
}

#[test]
fn accepts_prompt_none_on_its_own() {
    assert_eq!(parse("prompt=none").unwrap().prompt, ["none"]);
}

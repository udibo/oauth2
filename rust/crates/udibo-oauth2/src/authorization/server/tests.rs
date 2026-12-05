#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::time::Duration;

use super::*;

#[test]
fn expires_in_rounds_to_the_nearest_second() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
    let at = |millis: u64| now + Duration::from_millis(millis);
    assert_eq!(seconds_until(now, at(3_600_000)), 3600);
    assert_eq!(seconds_until(now, at(1_499)), 1);
    assert_eq!(seconds_until(now, at(1_500)), 2);
    assert_eq!(seconds_until(now, at(0)), 0);
    assert_eq!(seconds_until(now, now - Duration::from_secs(5)), 0);
}

#[test]
fn a_repeated_parameter_is_named_in_list_order() {
    let form = Form::parse(b"grant_type=a&grant_type=b&client_id=x&client_id=y");
    let error = assert_singletons(&form, &["client_id", "grant_type"]).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidRequest);
    assert_eq!(
        error.description(),
        Some("client_id parameter must not be repeated")
    );
    assert!(assert_singletons(&form, &["scope"]).is_ok());
}

/// Each endpoint of `spec/endpoints.yaml` as `key: value` pairs. The file is
/// flat YAML written by hand, so a line reader is enough.
fn spec_endpoints() -> Vec<std::collections::HashMap<String, String>> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/endpoints.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    text.split("\n  - ")
        .skip(1)
        .map(|block| {
            block
                .lines()
                .filter_map(|line| line.trim().split_once(": "))
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .collect()
        })
        .collect()
}

#[test]
fn endpoints_match_the_spec() {
    let spec = spec_endpoints();
    assert_eq!(spec.len(), Endpoint::ALL.len());
    for (entry, &endpoint) in spec.iter().zip(Endpoint::ALL) {
        assert_eq!(endpoint.key(), entry["key"]);
        assert_eq!(endpoint.path(), entry["path"], "{}", entry["key"]);
        let methods: Vec<&str> = endpoint.methods().iter().map(Method::as_str).collect();
        assert_eq!(
            format!("[{}]", methods.join(", ")),
            entry["methods"],
            "{}",
            entry["key"]
        );
        assert_eq!(
            endpoint.metadata_field(),
            entry.get("metadata_field").map(String::as_str),
            "{}",
            entry["key"]
        );
    }
}

#[test]
fn introspection_exp_rounds_down_on_both_sides_of_the_epoch() {
    let at = |millis: i64| {
        let magnitude = Duration::from_millis(millis.unsigned_abs());
        if millis < 0 {
            SystemTime::UNIX_EPOCH - magnitude
        } else {
            SystemTime::UNIX_EPOCH + magnitude
        }
    };
    assert_eq!(epoch_seconds_of(at(1_700_000_000_999)), 1_700_000_000);
    assert_eq!(epoch_seconds_of(at(-500)), -1);
    assert_eq!(epoch_seconds_of(at(-1000)), -1);
}

#[test]
fn built_in_grant_types_follow_the_spec_order() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/metadata.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    let order: Vec<&str> = text
        .split("grant_type_order:\n")
        .nth(1)
        .unwrap()
        .lines()
        .map_while(|line| line.strip_prefix("  - "))
        .collect();
    let known: Vec<&str> = GrantType::KNOWN.iter().map(GrantType::as_str).collect();
    assert_eq!(order, known);
}

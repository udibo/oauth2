#![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

use http::StatusCode;

use super::*;

fn response(status: u16, body: &str) -> Response<Bytes> {
    Response::builder()
        .status(status)
        .header(
            http::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )
        .body(Bytes::from(body.to_owned()))
        .unwrap()
}

#[test]
fn flattens_control_characters_and_caps_provider_text() {
    assert_eq!(
        sanitize_provider_text("  bad\r\n\u{1b}[31mline\u{85} "),
        "bad [31mline"
    );
    assert_eq!(
        sanitize_provider_text(&"é".repeat(300)).chars().count(),
        200
    );
}

#[test]
fn maps_an_error_body_to_its_code_and_status() {
    let error = error_from_response(
        &response(
            401,
            r#"{"error":"invalid_client","error_description":"bad\nsecret","error_uri":"https://e/x"}"#,
        ),
        "token endpoint",
    );
    assert_eq!(error.code(), ErrorCode::InvalidClient);
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(error.description(), Some("bad secret"));
    assert_eq!(error.uri(), Some("https://e/x"));
}

#[test]
fn scans_a_code_out_of_a_body_that_is_not_json() {
    let error = error_from_response(
        &response(400, r#"oops {"error" : "invalid_grant", truncated"#),
        "token endpoint",
    );
    assert_eq!(error.code(), ErrorCode::InvalidGrant);
    let error = error_from_response(&response(400, r#"{"error":"Not_Code"#), "token endpoint");
    assert_eq!(error.code(), ErrorCode::Server);
    assert_eq!(error.description(), Some("token endpoint: HTTP 400"));
    assert_eq!(error.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn reports_an_unlisted_code_as_a_server_error_naming_it() {
    let error = error_from_response(
        &response(
            400,
            r#"{"error":"vendor_specific","error_description":"no"}"#,
        ),
        "token endpoint",
    );
    assert_eq!(error.code(), ErrorCode::Server);
    assert_eq!(error.description(), Some("vendor_specific: no"));
}

#[test]
fn refuses_a_success_body_that_is_not_a_json_object() {
    let error = receive_json(&response(200, "[1]"), "discovery endpoint").unwrap_err();
    assert_eq!(
        error.description(),
        Some("the discovery endpoint returned a JSON array where a JSON object was required")
    );
    let error = receive_json(&response(200, "<html>"), "discovery endpoint").unwrap_err();
    assert_eq!(
        error.description(),
        Some(
            "the discovery endpoint returned a \"application/json\" response that was not valid JSON"
        )
    );
    let big = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_RESPONSE_BYTES));
    let error = receive_json(&response(200, &big), "token endpoint").unwrap_err();
    assert_eq!(error.code(), ErrorCode::Server);
}

#[test]
fn refuses_a_token_response_with_an_error_or_no_access_token() {
    let body = |text: &str| serde_json::from_str::<Map<String, Value>>(text).unwrap();
    let error =
        assert_token_response(&body(r#"{"error":"slow_down"}"#), "token endpoint").unwrap_err();
    assert_eq!(error.code(), ErrorCode::SlowDown);
    let error =
        assert_token_response(&body(r#"{"access_token":""}"#), "token endpoint").unwrap_err();
    assert_eq!(
        error.description(),
        Some("the token endpoint returned a success response with no \"access_token\"")
    );
    assert!(assert_token_response(&body(r#"{"access_token":"a"}"#), "token endpoint").is_ok());
}

#[test]
fn reads_at_most_the_spec_max_response_bytes() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/defaults.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    let value = text
        .split("  - name: max_response_bytes\n")
        .nth(1)
        .and_then(|entry| entry.lines().next())
        .and_then(|line| line.trim().strip_prefix("value: "))
        .unwrap();
    assert_eq!(MAX_RESPONSE_BYTES.to_string(), value);
}

#[test]
fn request_timeout_matches_the_spec() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/defaults.yaml");
    let spec = std::fs::read_to_string(path).unwrap();
    let entry = format!(
        "  - name: request_timeout\n    value: {}\n    unit: seconds\n",
        REQUEST_TIMEOUT.as_secs()
    );
    assert!(spec.contains(&entry));
}

use std::collections::HashMap;
use std::io;

use super::*;

/// Each error entry of `spec/errors.yaml` as `key: value` pairs. The file is
/// flat YAML written by hand, so a line reader is enough and keeps a YAML
/// parser out of the dependency graph.
fn spec_errors() -> Vec<HashMap<String, String>> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/errors.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    let errors = text.split("\nresponses:").next().unwrap();
    errors
        .split("\n  - code: ")
        .skip(1)
        .map(|block| {
            let mut lines = block.lines();
            let mut entry = HashMap::new();
            entry.insert("code".to_owned(), lines.next().unwrap().trim().to_owned());
            for line in lines {
                if let Some((key, value)) = line.trim().split_once(": ") {
                    entry.insert(key.to_owned(), value.to_owned());
                }
            }
            entry
        })
        .collect()
}

#[test]
fn error_codes_match_the_spec() {
    let spec = spec_errors();
    assert_eq!(spec.len(), ErrorCode::ALL.len());
    for (entry, &code) in spec.iter().zip(ErrorCode::ALL) {
        let name = &entry["code"];
        assert_eq!(code.as_str(), name);
        assert_eq!(name.parse::<ErrorCode>(), Ok(code));
        assert_eq!(code.status().as_str(), entry["status"], "{name}");
        assert_eq!(code.title(), entry["title"], "{name}");
        assert_eq!(
            code.default_description(),
            entry["default_description"],
            "{name}"
        );
        assert_eq!(
            code.bearer_challenge().to_string(),
            entry["bearer_challenge"],
            "{name}"
        );
        assert_eq!(
            code.dpop_challenge().to_string(),
            entry["dpop_challenge"],
            "{name}"
        );
    }
}

#[test]
fn allowed_error_headers_match_the_spec() {
    for (entry, &code) in spec_errors().iter().zip(ErrorCode::ALL) {
        let listed: Vec<String> = entry
            .get("headers")
            .map(|list| {
                list.trim_matches(['[', ']'])
                    .split(',')
                    .map(|name| name.trim().to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(code.own_headers(), listed, "{}", entry["code"]);
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/errors.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    let responses = text.split("\nresponses:").nth(1).unwrap();
    let mut names: Vec<String> = responses
        .lines()
        .filter_map(|line| line.trim().strip_prefix("- name: "))
        .map(str::to_ascii_lowercase)
        .collect();
    names.sort();
    names.dedup();
    assert_eq!(RESPONSE_ERROR_HEADERS, names);
}

#[test]
fn error_responses_drop_headers_the_spec_does_not_allow() {
    for code in ErrorCode::ALL.iter().copied() {
        let mut error = OAuth2Error::new(code, "failed");
        let allowed: Vec<&str> = RESPONSE_ERROR_HEADERS
            .iter()
            .chain(code.own_headers())
            .copied()
            .collect();
        for name in allowed
            .iter()
            .chain(&["set-cookie", "location", "x-application"])
        {
            error = error.with_header(
                HeaderName::from_static(name),
                HeaderValue::from_static("value"),
            );
        }
        for response in [error_response(&error), problem_details_response(&error)] {
            let mut names: Vec<&str> = response
                .headers()
                .keys()
                .map(HeaderName::as_str)
                .filter(|name| *name != "content-type")
                .collect();
            names.sort_unstable();
            let mut expected = allowed.clone();
            expected.sort_unstable();
            assert_eq!(names, expected, "{code}");
        }
    }
}

#[test]
fn rejects_codes_the_spec_does_not_list() {
    for code in ["", "custom_error", "INVALID_REQUEST", "invalid_request "] {
        assert_eq!(code.parse::<ErrorCode>(), Err(UnknownErrorCode), "{code:?}");
    }
}

#[test]
fn defaults_to_a_server_error() {
    let error = OAuth2Error::default();
    assert_eq!(error.code(), ErrorCode::Server);
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(error.uri(), None);
    assert_eq!(error.description(), None);
    assert_eq!(error.to_string(), "server_error");
}

#[test]
fn every_code_has_its_default_status() {
    let expected = [
        (ErrorCode::InvalidRequest, 400),
        (ErrorCode::InvalidClient, 401),
        (ErrorCode::InvalidGrant, 400),
        (ErrorCode::UnauthorizedClient, 400),
        (ErrorCode::UnsupportedTokenType, 400),
        (ErrorCode::UnsupportedGrantType, 400),
        (ErrorCode::AccessDenied, 401),
        (ErrorCode::InvalidToken, 401),
        (ErrorCode::InsufficientScope, 403),
        (ErrorCode::InsufficientPermissions, 403),
        (ErrorCode::UnsupportedResponseType, 400),
        (ErrorCode::InvalidTarget, 400),
        (ErrorCode::InvalidDpopProof, 400),
        (ErrorCode::UseDpopNonce, 400),
        (ErrorCode::InvalidScope, 400),
        (ErrorCode::Server, 500),
        (ErrorCode::TemporarilyUnavailable, 503),
        (ErrorCode::AuthorizationPending, 400),
        (ErrorCode::SlowDown, 400),
        (ErrorCode::ExpiredToken, 400),
        (ErrorCode::LoginRequired, 400),
        (ErrorCode::ConsentRequired, 400),
        (ErrorCode::InteractionRequired, 400),
        (ErrorCode::AccountSelectionRequired, 400),
        (ErrorCode::RequestNotSupported, 400),
        (ErrorCode::RequestUriNotSupported, 400),
    ];
    for (code, status) in expected {
        let error = OAuth2Error::from(code);
        assert_eq!(error.status().as_u16(), status, "{code}");
        assert_eq!(error.code(), code);
    }
}

#[test]
fn exposes_a_client_error_description_and_falls_back_to_the_default() {
    let error = OAuth2Error::new(ErrorCode::InvalidRequest, "missing parameter");
    assert_eq!(error.description(), Some("missing parameter"));
    assert_eq!(error.exposed_description(), "missing parameter");

    let bare = OAuth2Error::from(ErrorCode::InvalidRequest);
    assert_eq!(
        bare.exposed_description(),
        "The server cannot process the request due to a client error."
    );
}

#[test]
fn treats_an_empty_description_as_none() {
    let error = OAuth2Error::new(ErrorCode::InvalidGrant, "");
    assert_eq!(error.description(), None);
    assert_eq!(
        error.exposed_description(),
        "The server cannot process the request due to a client error."
    );
    assert_eq!(error.with_uri("").uri(), None);
}

#[test]
fn never_exposes_a_server_error_description_by_default() {
    let internal = OAuth2Error::new(ErrorCode::Server, "db password=hunter2");
    assert_eq!(
        internal.to_response_body().error_description.as_deref(),
        Some("The server encountered an unexpected condition.")
    );
    let unavailable = OAuth2Error::new(
        ErrorCode::TemporarilyUnavailable,
        "pool exhausted at 10.0.0.5",
    );
    assert_eq!(
        unavailable.exposed_description(),
        "The server is currently unavailable."
    );
    let upgraded =
        OAuth2Error::new(ErrorCode::InvalidGrant, "x").with_status(StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        upgraded.exposed_description(),
        "The server is currently unavailable."
    );
}

#[test]
fn chooses_what_to_expose() {
    let shown =
        OAuth2Error::new(ErrorCode::TemporarilyUnavailable, "retry in a minute").with_expose(true);
    assert_eq!(shown.exposed_description(), "retry in a minute");
    let hidden = OAuth2Error::new(ErrorCode::InvalidGrant, "row 42 missing").with_expose(false);
    assert_eq!(
        hidden.exposed_description(),
        "The server cannot process the request due to a client error."
    );
    let replaced =
        OAuth2Error::new(ErrorCode::Server, "internal").with_exposed_description("try again");
    assert_eq!(replaced.exposed_description(), "try again");
    assert_eq!(replaced.description(), Some("internal"));
}

#[test]
fn takes_the_default_description_from_the_actual_status() {
    let error = OAuth2Error::from(ErrorCode::InvalidRequest).with_status(StatusCode::UNAUTHORIZED);
    assert_eq!(
        error.exposed_description(),
        "Authentication is required to access this resource."
    );
    assert_eq!(
        default_exposed_description(StatusCode::IM_A_TEAPOT),
        "The server refuses to brew coffee because it is a teapot."
    );
    assert_eq!(
        default_exposed_description(StatusCode::from_u16(499).unwrap()),
        "A client error occurred."
    );
    assert_eq!(
        default_exposed_description(StatusCode::from_u16(599).unwrap()),
        "A server error occurred."
    );
}

#[test]
fn overrides_the_status() {
    let error = OAuth2Error::default().with_status(StatusCode::BAD_REQUEST);
    assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    assert_eq!(error.code(), ErrorCode::Server);
}

#[test]
fn keeps_the_source_without_sending_it() {
    let error = OAuth2Error::new(ErrorCode::InvalidGrant, "failed")
        .with_source(io::Error::other("original error"));
    assert_eq!(error.source().unwrap().to_string(), "original error");
    assert_eq!(
        error.to_response_body(),
        ErrorResponse {
            error: "invalid_grant".to_owned(),
            error_description: Some("failed".to_owned()),
            error_uri: None,
        }
    );
}

#[test]
fn wraps_an_unexpected_error_as_a_server_error() {
    let error = OAuth2Error::unexpected(io::Error::other("database down"));
    assert_eq!(error.code(), ErrorCode::Server);
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(error.description(), Some("unexpected error"));
    assert_eq!(
        error.exposed_description(),
        "The server encountered an unexpected condition."
    );
    assert_eq!(error.source().unwrap().to_string(), "database down");
}

#[test]
fn writes_the_rfc_6749_response_body() {
    let error =
        OAuth2Error::new(ErrorCode::InvalidRequest, "Error").with_uri("https://example.com");
    let body = serde_json::to_value(error.to_response_body()).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "error": "invalid_request",
            "error_description": "Error",
            "error_uri": "https://example.com",
        })
    );

    let bare =
        serde_json::to_value(OAuth2Error::from(ErrorCode::SlowDown).to_response_body()).unwrap();
    assert_eq!(
        bare,
        serde_json::json!({
            "error": "slow_down",
            "error_description": "The server cannot process the request due to a client error.",
        })
    );
}

#[test]
fn displays_the_code_and_description() {
    let error = OAuth2Error::new(ErrorCode::InvalidScope, "invalid scope");
    assert_eq!(error.to_string(), "invalid_scope: invalid scope");
    assert_eq!(error.code().as_str(), "invalid_scope");
}

#[test]
fn compares_everything_but_the_source() {
    let a = OAuth2Error::new(ErrorCode::InvalidGrant, "x").with_source(io::Error::other("a"));
    let b = OAuth2Error::new(ErrorCode::InvalidGrant, "x");
    assert_eq!(a, b);
    assert_ne!(b, b.clone().with_uri("https://example.com"));
    assert_ne!(b, b.clone().with_status(StatusCode::UNAUTHORIZED));
    assert_ne!(b, OAuth2Error::from(ErrorCode::InvalidGrant));
    assert_ne!(b, b.clone().with_expose(false));
    assert_ne!(b, b.clone().with_exposed_description("y"));
}

#[test]
fn compares_headers() {
    let b = OAuth2Error::new(ErrorCode::InvalidGrant, "x");
    assert_ne!(
        b,
        b.clone().with_header(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store")
        )
    );
}

#[test]
fn with_header_replaces_a_value_already_set() {
    let error = OAuth2Error::from(ErrorCode::InvalidClient)
        .with_header(
            http::header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic"),
        )
        .with_header(
            http::header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"service\""),
        );
    let values: Vec<_> = error
        .headers()
        .get_all(http::header::WWW_AUTHENTICATE)
        .iter()
        .collect();
    assert_eq!(values, ["Basic realm=\"service\""]);
}

#[test]
fn error_response_renders_the_rfc_6749_body_status_and_headers() {
    let mut error = OAuth2Error::new(ErrorCode::InvalidClient, "client authentication failed")
        .with_uri("https://example.com/errors/invalid_client")
        .with_header(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    error
        .headers_mut()
        .append(http::header::VARY, HeaderValue::from_static("Origin"));
    let response = error_response(&error);
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers()[CONTENT_TYPE],
        "application/json;charset=UTF-8"
    );
    assert_eq!(response.headers()[http::header::CACHE_CONTROL], "no-store");
    assert!(!response.headers().contains_key(http::header::VARY));
    assert_eq!(
        response.body().as_ref(),
        br#"{"error":"invalid_client","error_description":"client authentication failed","error_uri":"https://example.com/errors/invalid_client"}"#
    );
}

#[test]
fn error_response_keeps_its_own_content_type() {
    let error = OAuth2Error::from(ErrorCode::InvalidRequest)
        .with_header(CONTENT_TYPE, HeaderValue::from_static("text/html"));
    let response = error_response(&error);
    let values: Vec<_> = response.headers().get_all(CONTENT_TYPE).iter().collect();
    assert_eq!(values, ["application/json;charset=UTF-8"]);
}

#[test]
fn error_response_never_sends_a_server_errors_internal_description() {
    let response = error_response(&OAuth2Error::new(ErrorCode::Server, "pool exhausted"));
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response.body().as_ref(),
        br#"{"error":"server_error","error_description":"The server encountered an unexpected condition."}"#
    );
}

#[test]
fn error_response_answers_with_a_changed_status() {
    let error = OAuth2Error::new(
        ErrorCode::InvalidRequest,
        "request body exceeds 65536 bytes",
    )
    .with_status(StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        error_response(&error).status(),
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[test]
fn error_response_keeps_every_value_of_a_repeated_header() {
    let mut error = OAuth2Error::from(ErrorCode::InvalidRequest);
    let headers = error.headers_mut();
    headers.append(
        http::header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer"),
    );
    headers.append(
        http::header::WWW_AUTHENTICATE,
        HeaderValue::from_static("DPoP"),
    );
    let response = error_response(&error);
    let values: Vec<_> = response
        .headers()
        .get_all(http::header::WWW_AUTHENTICATE)
        .iter()
        .collect();
    assert_eq!(values, ["Bearer", "DPoP"]);
}

#[test]
fn problem_details_response_keeps_every_value_of_a_repeated_header() {
    let mut error = OAuth2Error::from(ErrorCode::InvalidRequest);
    let headers = error.headers_mut();
    headers.append(
        http::header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer"),
    );
    headers.append(
        http::header::WWW_AUTHENTICATE,
        HeaderValue::from_static("DPoP"),
    );
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    let response = problem_details_response(&error);
    let values: Vec<_> = response
        .headers()
        .get_all(http::header::WWW_AUTHENTICATE)
        .iter()
        .collect();
    assert_eq!(values, ["Bearer", "DPoP"]);
    assert_eq!(response.headers()[CONTENT_TYPE], PROBLEM_JSON);
}

#[test]
fn to_http_error_keeps_the_error_as_its_source_and_hides_a_server_error_message() {
    let error = OAuth2Error::new(ErrorCode::Server, "pool exhausted");
    let http_error = error.to_http_error();
    assert_eq!(http_error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(http_error.message(), "pool exhausted");
    assert_eq!(
        http_error.detail(),
        "The server encountered an unexpected condition."
    );
    let source = StdError::source(&http_error)
        .and_then(|source| source.downcast_ref::<OAuth2Error>())
        .unwrap();
    assert_eq!(source, &error);
}

#[test]
fn to_http_error_answers_500_for_a_status_outside_the_error_range() {
    let error = OAuth2Error::new(ErrorCode::InvalidRequest, "odd").with_status(StatusCode::OK);
    let http_error = error.to_http_error();
    assert_eq!(http_error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(!http_error.expose());
}

#[test]
fn the_code_and_uri_win_over_extensions_named_error_and_error_uri() {
    let error = OAuth2Error::new(ErrorCode::InvalidGrant, "expired")
        .with_extension("error", "something_else")
        .with_extension("error_uri", "https://wrong.example");
    let body = serde_json::to_value(error.problem_details()).unwrap();
    assert_eq!(body["error"], "invalid_grant");
    assert!(body.get("error_uri").is_none());
    assert!(body.get("type").is_none());
}

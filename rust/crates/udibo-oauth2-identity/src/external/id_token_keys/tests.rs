use futures_executor::block_on;
use serde_json::json;
use udibo_oauth2::crypto::base64url_encode;

use super::*;
use crate::external::test_support::{
    FakeHttp, json as reply_json, respond, sign_test_id_token, test_jwks,
};
use crate::test_support::ManualClock;

const JWKS_URI: &str = "https://sso.example/jwks";

fn key_set(status: u16) -> (Arc<FakeHttp>, Arc<ManualClock>, ProviderKeySet) {
    let http = FakeHttp::new(move |_| {
        if status == 200 {
            reply_json(200, &test_jwks())
        } else {
            respond(status, None, "down")
        }
    });
    let clock = ManualClock::new();
    let keys = ProviderKeySet::new(
        "oidc",
        "issuer \"https://sso.example\"",
        Arc::clone(&http) as Arc<dyn HttpClient>,
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    (http, clock, keys)
}

fn segment(value: &Value) -> String {
    base64url_encode(value.to_string().as_bytes())
}

fn refused(keys: &ProviderKeySet, token: &str) -> ExternalAuthError {
    let error = block_on(keys.verify(JWKS_URI, token)).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    error
}

#[test]
fn verifies_a_token_signed_by_a_published_key() {
    let (_, _, keys) = key_set(200);
    let claims = block_on(keys.verify(JWKS_URI, &sign_test_id_token(&json!({ "sub": "a" }))));
    assert_eq!(claims.unwrap()["sub"], json!("a"));
}

#[test]
fn refuses_an_unsecured_token_without_fetching_keys() {
    let (http, _, keys) = key_set(200);
    let token = format!(
        "{}.{}.",
        segment(&json!({ "alg": "none" })),
        segment(&json!({ "sub": "a" }))
    );
    refused(&keys, &token);
    let token = format!(
        "{}.{}.c2ln",
        segment(&json!({ "alg": "none" })),
        segment(&json!({ "sub": "a" }))
    );
    assert!(refused(&keys, &token).message().contains("\"none\""));
    assert_eq!(http.hits("/jwks"), 0);
}

#[test]
fn refuses_a_signature_over_other_claims() {
    let (_, _, keys) = key_set(200);
    let good = sign_test_id_token(&json!({ "sub": "a" }));
    let forged = sign_test_id_token(&json!({ "sub": "b" }));
    let parts: Vec<&str> = good.split('.').collect();
    let token = format!(
        "{}.{}.{}",
        parts[0],
        parts[1],
        forged.rsplit('.').next().unwrap()
    );
    assert!(refused(&keys, &token).message().contains("did not verify"));
}

#[test]
fn refuses_a_crit_header_and_a_malformed_segment() {
    let (_, _, keys) = key_set(200);
    let token = format!(
        "{}.{}.c2ln",
        segment(&json!({ "alg": "ES256", "crit": ["x"] })),
        segment(&json!({ "sub": "a" }))
    );
    assert!(refused(&keys, &token).message().contains("crit"));
    assert!(
        refused(&keys, "a.b")
            .message()
            .contains("malformed id_token")
    );
    assert!(refused(&keys, "!!.e30.c2ln").message().contains("header"));
}

#[test]
fn fails_closed_when_the_keys_cannot_be_fetched() {
    let (_, _, keys) = key_set(503);
    let error = refused(&keys, &sign_test_id_token(&json!({ "sub": "a" })));
    assert!(error.message().contains("HTTP 503"));
}

#[test]
fn refetches_for_an_unknown_kid_at_most_once_per_interval() {
    let (http, clock, keys) = key_set(200);
    let mut header = Map::new();
    header.insert("alg".into(), Value::from("ES256"));
    header.insert("kid".into(), Value::from("unknown"));
    let token = format!(
        "{}.{}",
        segment(&Value::Object(header)),
        sign_test_id_token(&json!({ "sub": "a" }))
            .split_once('.')
            .unwrap()
            .1
    );
    refused(&keys, &token);
    refused(&keys, &token);
    assert_eq!(http.hits("/jwks"), 1);
    clock.advance(UNKNOWN_KID_REFETCH_INTERVAL);
    refused(&keys, &token);
    assert_eq!(http.hits("/jwks"), 2);
}

#[test]
fn hashes_an_access_token_as_at_hash() {
    assert_eq!(
        access_token_hash("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"),
        "77QmUPtjPfzWtF2AnpK9RQ"
    );
}

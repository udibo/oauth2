#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use serde_json::json;

use super::*;

const ISSUER: &str = "https://auth.example";
const NOW: u64 = 1_700_000_000;

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(NOW)
}

fn issuers() -> Vec<String> {
    vec![ISSUER.to_owned()]
}

fn claims(extra: &Value) -> Map<String, Value> {
    let mut claims = json!({
        "iss": ISSUER,
        "sub": "user-1",
        "aud": "app",
        "exp": NOW + 60,
        "iat": NOW,
    });
    for (name, value) in extra.as_object().unwrap() {
        if value.is_null() {
            claims.as_object_mut().unwrap().remove(name);
        } else {
            claims[name] = value.clone();
        }
    }
    claims.as_object().unwrap().clone()
}

fn problem(extra: &Value) -> IdTokenRejected {
    let issuers = issuers();
    check_id_token_claims(
        &claims(extra),
        &IdTokenClaimRules::new(&issuers, "app", now()),
    )
    .unwrap_err()
}

#[test]
fn claims_from_the_issuer_for_this_client_that_have_not_expired_pass() {
    let issuers = issuers();
    let rules = IdTokenClaimRules::new(&issuers, "app", now());
    assert!(check_id_token_claims(&claims(&json!({})), &rules).is_ok());
    assert!(check_id_token_claims(&claims(&json!({ "aud": ["app"] })), &rules).is_ok());
    let two = claims(&json!({ "aud": ["app", "api"], "azp": "app" }));
    assert!(check_id_token_claims(&two, &rules).is_ok());
}

#[test]
fn iss_must_be_one_of_the_issuers() {
    let error = problem(&json!({ "iss": "https://other.example" }));
    assert_eq!(error.kind(), IdTokenRejectedKind::Invalid);
    assert!(
        error
            .message()
            .starts_with("id_token \"iss\" is \"https://other.example\" but the expected issuer")
    );
    assert!(
        problem(&json!({ "iss": null }))
            .message()
            .contains("\"undefined\"")
    );
    let issuers = vec![ISSUER.to_owned(), "https://moved.example".to_owned()];
    let rules = IdTokenClaimRules::new(&issuers, "app", now());
    let moved = claims(&json!({ "iss": "https://moved.example" }));
    assert!(check_id_token_claims(&moved, &rules).is_ok());
}

#[test]
fn aud_must_include_this_client() {
    for aud in [json!("api"), json!(["api"]), json!(7), Value::Null] {
        let message = problem(&json!({ "aud": aud })).message().to_owned();
        assert!(
            message.contains("does not include clientId \"app\""),
            "{message}"
        );
    }
}

#[test]
fn azp_must_be_this_client_when_present_or_with_several_audiences() {
    assert!(
        problem(&json!({ "aud": ["app", "api"] }))
            .message()
            .contains("\"azp\" (undefined)")
    );
    assert!(
        problem(&json!({ "azp": "other" }))
            .message()
            .contains("\"azp\" (other) is not this clientId")
    );
    let issuers = issuers();
    let ignore = IdTokenClaimRules::new(&issuers, "app", now()).with_azp(AzpPolicy::Ignore);
    assert!(check_id_token_claims(&claims(&json!({ "azp": "other" })), &ignore).is_ok());
    assert_eq!(AzpPolicy::default(), AzpPolicy::Conditional);
}

#[test]
fn exp_is_required_and_held_to_the_tolerance() {
    assert!(
        problem(&json!({ "exp": null }))
            .message()
            .contains("exp=undefined")
    );
    let past = NOW - ID_TOKEN_CLOCK_TOLERANCE.as_secs() - 1;
    assert!(
        problem(&json!({ "exp": past }))
            .message()
            .contains("expired")
    );
    let issuers = issuers();
    let rules = IdTokenClaimRules::new(&issuers, "app", now());
    let within = claims(&json!({ "exp": NOW - ID_TOKEN_CLOCK_TOLERANCE.as_secs() + 1 }));
    assert!(check_id_token_claims(&within, &rules).is_ok());
    let strict = rules.with_leeway(Duration::ZERO);
    assert!(check_id_token_claims(&within, &strict).is_err());
}

#[test]
fn iat_is_required_and_neither_iat_nor_nbf_may_be_ahead() {
    assert!(
        problem(&json!({ "iat": null }))
            .message()
            .contains("no \"iat\"")
    );
    let ahead = NOW + ID_TOKEN_CLOCK_TOLERANCE.as_secs() + 1;
    for name in ["iat", "nbf"] {
        let message = problem(&json!({ name: ahead })).message().to_owned();
        assert!(message.contains(&format!("\"{name}\"")), "{message}");
        assert!(message.contains("120s of clock tolerance"), "{message}");
    }
    assert!(
        problem(&json!({ "nbf": "soon" }))
            .message()
            .contains("\"nbf\"")
    );
}

#[test]
fn a_nonce_sent_must_come_back() {
    let issuers = issuers();
    let rules = IdTokenClaimRules::new(&issuers, "app", now()).with_nonce("n-1");
    assert!(check_id_token_claims(&claims(&json!({ "nonce": "n-1" })), &rules).is_ok());
    for nonce in [json!("n-2"), Value::Null, json!(1)] {
        let error = check_id_token_claims(&claims(&json!({ "nonce": nonce })), &rules).unwrap_err();
        assert_eq!(error.kind(), IdTokenRejectedKind::NonceMismatch);
    }
}

#[test]
fn a_refreshed_token_keeps_the_original_iss_and_sub() {
    let issuers = issuers();
    let original = claims(&json!({}));
    let rules = IdTokenClaimRules::new(&issuers, "app", now()).with_original(&original);
    assert!(check_id_token_claims(&claims(&json!({ "iat": NOW - 5 })), &rules).is_ok());
    let error = check_id_token_claims(&claims(&json!({ "sub": "user-2" })), &rules).unwrap_err();
    assert!(error.message().contains("original \"iss\" and \"sub\""));
    let empty = Map::new();
    let unknown = IdTokenClaimRules::new(&issuers, "app", now()).with_original(&empty);
    assert!(check_id_token_claims(&claims(&json!({})), &unknown).is_err());
}

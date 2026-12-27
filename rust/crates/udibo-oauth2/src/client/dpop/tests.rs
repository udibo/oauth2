#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::time::{Duration, SystemTime};

use super::*;
use crate::clock::tests::Fixed;
use crate::crypto::{Jwk, base64url_decode, jwk_thumbprint};

fn decode(segment: &str) -> Value {
    serde_json::from_slice(&base64url_decode(segment).unwrap()).unwrap()
}

#[test]
fn debug_omits_presented_credentials() {
    let url = Url::parse("https://example.org/path?code=presented-code").unwrap();
    let claims = DpopProofClaims::new("GET", &url)
        .with_access_token("presented-token")
        .with_nonce("presented-nonce");
    assert!(!format!("{claims:?}").contains("presented-"));
}

#[test]
fn signs_a_proof_naming_the_request_with_a_fresh_jti() {
    let key = DpopKey::generate().unwrap();
    let url = Url::parse("https://API.example.com:443/orders?page=2#top").unwrap();
    let clock = Fixed(SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_999));
    let claims = DpopProofClaims::new("get", &url)
        .with_access_token("access-token")
        .with_nonce("server-nonce")
        .with_clock(&clock);
    let proof = create_dpop_proof(&key, &claims).unwrap();
    let parts: Vec<&str> = proof.split('.').collect();
    assert_eq!(parts.len(), 3);

    let header = decode(parts[0]);
    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["jwk"], Value::Object(key.public_jwk().clone()));

    let payload = decode(parts[1]);
    assert_eq!(payload["htm"], "GET");
    assert_eq!(payload["htu"], "https://api.example.com/orders");
    assert_eq!(payload["iat"], 1_700_000_000);
    assert_eq!(payload["nonce"], "server-nonce");
    assert_eq!(
        payload["ath"],
        base64url_encode(&sha256(b"access-token")).as_str()
    );
    assert_eq!(payload["jti"].as_str().unwrap().len(), 36);

    let again = create_dpop_proof(&key, &claims).unwrap();
    assert_ne!(
        decode(again.split('.').nth(1).unwrap())["jti"],
        payload["jti"]
    );

    let jwk: Jwk = serde_json::from_value(header["jwk"].clone()).unwrap();
    let verifying = Active::verifying_key_from_jwk(SignatureAlgorithm::Es256, &jwk).unwrap();
    let input = format!("{}.{}", parts[0], parts[1]);
    assert!(Active::verify(
        &verifying,
        input.as_bytes(),
        &base64url_decode(parts[2]).unwrap()
    ));
}

#[test]
fn leaves_out_ath_and_nonce_when_not_given() {
    let key = DpopKey::generate().unwrap();
    let url = Url::parse("https://api.example.com/orders").unwrap();
    let proof = create_dpop_proof(&key, &DpopProofClaims::new("POST", &url)).unwrap();
    let payload = decode(proof.split('.').nth(1).unwrap());
    assert!(payload.get("ath").is_none() && payload.get("nonce").is_none());
    assert!(payload["iat"].as_u64().unwrap() > 1_700_000_000);
}

#[test]
fn exposes_only_the_public_key() {
    let key = DpopKey::generate().unwrap();
    let names: Vec<&str> = key.public_jwk().keys().map(String::as_str).collect();
    assert_eq!(names, ["crv", "kty", "x", "y"]);
    assert_eq!(key.public_jwk()["crv"], "P-256");
    assert!(jwk_thumbprint(key.public_jwk()).is_ok());
    let debug = format!("{key:?}");
    assert!(debug.contains("public_jwk") && !debug.contains("\"d\""));
}

#[cfg(feature = "resource")]
#[test]
fn makes_proofs_the_server_verifier_accepts() {
    use http::{HeaderMap, HeaderValue, Method};

    use crate::dpop::{DpopOptions, DpopProofTarget, MemoryDpopReplayStore, verify_dpop_proof};
    use crate::models::Client;

    #[derive(Clone, Debug)]
    struct TestClient;
    impl Client for TestClient {
        fn id(&self) -> &str {
            "client"
        }
    }
    #[derive(Clone, Debug)]
    struct App;
    impl crate::OAuth2Types for App {
        type Client = TestClient;
        type User = String;
    }

    let key = DpopKey::generate().unwrap();
    let url = Url::parse("https://api.example.com/orders?page=2").unwrap();
    let proof = create_dpop_proof(
        &key,
        &DpopProofClaims::new("GET", &url).with_access_token("token"),
    )
    .unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("dpop", HeaderValue::from_str(&proof).unwrap());
    let target = DpopProofTarget::new(&Method::GET, &url).with_access_token("token");
    let options = DpopOptions::<App>::new(MemoryDpopReplayStore::new());
    let verified = futures_executor::block_on(verify_dpop_proof(&headers, &target, &options))
        .unwrap()
        .unwrap();
    assert_eq!(verified.jkt, jwk_thumbprint(key.public_jwk()).unwrap());
}

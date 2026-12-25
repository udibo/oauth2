#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use futures_executor::block_on;
use http::Response;
use serde_json::json;

use super::*;
use crate::crypto::{PrivateKey, base64url_encode};

pub(crate) const TEST_KID: &str = "test-key";
const JWKS_URI: &str = "https://auth.example/jwks";

fn test_key() -> &'static PrivateKey {
    static KEY: OnceLock<PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| PrivateKey::generate(PublicKeyAlgorithm::Es256).unwrap())
}

fn other_key() -> &'static PrivateKey {
    static KEY: OnceLock<PrivateKey> = OnceLock::new();
    KEY.get_or_init(|| PrivateKey::generate(PublicKeyAlgorithm::Es256).unwrap())
}

fn jwk_of(key: &PrivateKey, kid: &str) -> Value {
    let mut jwk = key.public_jwk();
    jwk.insert("kid".to_owned(), json!(kid));
    Value::Object(jwk)
}

/// The JWKS holding the key [`sign_test_id_token`] signs with.
pub(crate) fn test_jwks() -> Value {
    json!({ "keys": [jwk_of(test_key(), TEST_KID)] })
}

/// A fixed key set holding the test key.
pub(crate) fn test_key_set() -> Arc<IdTokenKeySet> {
    Arc::new(IdTokenKeySet::from_jwks(&test_jwks()).unwrap())
}

fn segment(value: &Value) -> String {
    base64url_encode(value.to_string().as_bytes())
}

fn sign_with(key: &PrivateKey, header: &Value, claims: &Value) -> String {
    let input = format!("{}.{}", segment(header), segment(claims));
    let signature = key.sign(input.as_bytes()).unwrap();
    format!("{input}.{}", base64url_encode(&signature))
}

/// `claims` as an ES256 ID token signed by the test key.
pub(crate) fn sign_test_id_token(claims: &Value) -> String {
    sign_with(
        test_key(),
        &json!({ "alg": "ES256", "kid": TEST_KID, "typ": "JWT" }),
        claims,
    )
}

/// `claims` as an ES256 token from the test key with header `typ`.
pub(crate) fn sign_test_token_typed(typ: &str, claims: &Value) -> String {
    sign_with(
        test_key(),
        &json!({ "alg": "ES256", "kid": TEST_KID, "typ": typ }),
        claims,
    )
}

/// `claims` as an ES256 ID token signed by a key no test JWKS publishes.
pub(crate) fn sign_with_other_key(claims: &Value) -> String {
    sign_with(
        other_key(),
        &json!({ "alg": "ES256", "kid": TEST_KID }),
        claims,
    )
}

struct Jwks {
    fetches: AtomicUsize,
    replies: Mutex<Vec<Result<Response<Bytes>, HttpError>>>,
}

impl Jwks {
    fn new(replies: Vec<Result<Response<Bytes>, HttpError>>) -> Arc<Self> {
        Arc::new(Self {
            fetches: AtomicUsize::new(0),
            replies: Mutex::new(replies),
        })
    }

    fn serving(body: &Value) -> Arc<Self> {
        Self::new((0..8).map(|_| Ok(reply(200, body))).collect())
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
}

fn reply(status: u16, body: &Value) -> Response<Bytes> {
    Response::builder()
        .status(status)
        .body(Bytes::from(body.to_string()))
        .unwrap()
}

#[async_trait]
impl HttpClient for Jwks {
    async fn send(
        &self,
        request: Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<Response<Bytes>, HttpError> {
        assert_eq!(request.uri().to_string(), JWKS_URI);
        assert_eq!(limits.max_response_bytes, MAX_JWKS_BYTES);
        self.fetches.fetch_add(1, Ordering::SeqCst);
        self.replies.lock().unwrap().remove(0)
    }
}

#[derive(Debug)]
struct TestClock(Mutex<SystemTime>);

impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(SystemTime::UNIX_EPOCH)))
    }

    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

fn fetching(http: &Arc<Jwks>, clock: &Arc<TestClock>) -> IdTokenKeySet {
    IdTokenKeySet::new(Arc::clone(http) as Arc<dyn HttpClient>)
        .with_clock(Arc::clone(clock) as Arc<dyn Clock>)
        .with_label("the test issuer")
}

fn refused(keys: &IdTokenKeySet, token: &str) -> String {
    let error = block_on(keys.verify(Some(JWKS_URI), token)).unwrap_err();
    assert_eq!(error.kind(), IdTokenRejectedKind::Invalid);
    error.message().to_owned()
}

#[test]
fn a_token_signed_by_a_fixed_key_verifies_and_returns_its_claims_and_alg() {
    let token = sign_test_id_token(&json!({ "sub": "user-1" }));
    let (claims, alg) = block_on(test_key_set().verify(None, &token)).unwrap();
    assert_eq!(claims["sub"], "user-1");
    assert_eq!(alg, "ES256");
}

#[test]
fn a_malformed_token_is_refused() {
    let keys = test_key_set();
    let good = sign_test_id_token(&json!({ "sub": "a" }));
    let parts: Vec<&str> = good.split('.').collect();
    assert!(refused(&keys, "a.b").contains("malformed id_token."));
    assert!(refused(&keys, &format!(".{}.{}", parts[1], parts[2])).contains("header"));
    assert!(refused(&keys, &format!("{}.!!.{}", parts[0], parts[2])).contains("payload"));
    let array = base64url_encode(b"[1]");
    assert!(refused(&keys, &format!("{}.{array}.{}", parts[0], parts[2])).contains("payload"));
    assert!(refused(&keys, &format!("{}.{}.", parts[0], parts[1])).contains("signature"));
}

#[test]
fn a_token_with_an_alg_not_accepted_is_refused() {
    let keys = test_key_set();
    for alg in ["none", "HS256", "RS512"] {
        let token = sign_with(test_key(), &json!({ "alg": alg }), &json!({}));
        assert!(refused(&keys, &token).contains("which is not one of ES256, RS256"));
    }
    let rs_only = IdTokenKeySet::from_jwks(&test_jwks())
        .unwrap()
        .with_algorithms(&["RS256"])
        .unwrap();
    assert_eq!(rs_only.algorithms(), ["RS256"]);
    let message = refused(&rs_only, &sign_test_id_token(&json!({})));
    assert!(
        message.contains("\"ES256\", which is not one of RS256"),
        "{message}"
    );
}

#[test]
fn crit_typ_and_kid_headers_are_checked() {
    let keys = test_key_set();
    let crit = sign_with(
        test_key(),
        &json!({ "alg": "ES256", "crit": ["exp"] }),
        &json!({}),
    );
    assert!(refused(&keys, &crit).contains("\"crit\" header"));
    let typ = sign_with(
        test_key(),
        &json!({ "alg": "ES256", "typ": "at+jwt" }),
        &json!({}),
    );
    assert!(refused(&keys, &typ).contains("typ \"at+jwt\""));
    let app_jwt = sign_with(
        test_key(),
        &json!({ "alg": "ES256", "typ": "application/jwt" }),
        &json!({}),
    );
    assert!(block_on(keys.verify(None, &app_jwt)).is_ok());
    let kid = sign_with(test_key(), &json!({ "alg": "ES256", "kid": 7 }), &json!({}));
    assert!(refused(&keys, &kid).contains("not a string"));
    let no_kid = sign_with(test_key(), &json!({ "alg": "ES256" }), &json!({}));
    assert!(block_on(keys.verify(None, &no_kid)).is_ok());
    let strict = IdTokenKeySet::from_jwks(&test_jwks())
        .unwrap()
        .requiring_kid();
    assert!(refused(&strict, &no_kid).contains("no \"kid\""));
    let empty_kid = sign_with(
        test_key(),
        &json!({ "alg": "ES256", "kid": "" }),
        &json!({}),
    );
    assert!(refused(&strict, &empty_kid).contains("no \"kid\""));
}

#[test]
fn a_token_no_published_key_verifies_is_refused() {
    let keys = test_key_set();
    let unknown = sign_with(
        test_key(),
        &json!({ "alg": "ES256", "kid": "missing" }),
        &json!({}),
    );
    assert!(refused(&keys, &unknown).contains("has no ES256 key with kid \"missing\""));
    assert!(refused(&keys, &sign_with_other_key(&json!({}))).contains("signature did not verify"));
    let token = sign_test_id_token(&json!({ "sub": "a" }));
    let parts: Vec<&str> = token.split('.').collect();
    let tampered = format!(
        "{}.{}.{}",
        parts[0],
        segment(&json!({ "sub": "b" })),
        parts[2]
    );
    assert!(refused(&keys, &tampered).contains("signature did not verify"));
}

#[test]
fn keys_whose_use_alg_or_ops_rule_them_out_are_skipped() {
    let mut jwk = jwk_of(test_key(), TEST_KID);
    for (name, value) in [
        ("use", json!("enc")),
        ("alg", json!("RS256")),
        ("key_ops", json!(["sign"])),
        ("crv", json!("P-384")),
    ] {
        let mut changed = jwk.clone();
        changed[name] = value;
        let keys = IdTokenKeySet::from_jwks(&json!({ "keys": [changed] })).unwrap();
        assert!(refused(&keys, &sign_test_id_token(&json!({}))).contains("has no ES256 key"));
    }
    jwk["use"] = json!("sig");
    jwk["key_ops"] = json!(["verify"]);
    jwk["alg"] = json!("ES256");
    let keys = IdTokenKeySet::from_jwks(&json!({ "keys": [jwk] })).unwrap();
    assert!(block_on(keys.verify(None, &sign_test_id_token(&json!({})))).is_ok());
}

#[test]
fn a_fixed_set_needs_a_keys_array_of_bounded_size() {
    let error = IdTokenKeySet::from_jwks(&json!({})).unwrap_err();
    assert!(error.message().contains("no \"keys\" array"));
    let too_many = json!({ "keys": vec![json!({}); MAX_JWKS_KEYS + 1] });
    let error = IdTokenKeySet::from_jwks(&too_many).unwrap_err();
    assert!(error.message().contains("more than 128 keys"));
}

#[test]
fn the_algorithm_list_must_be_non_empty_and_supported() {
    let keys = || IdTokenKeySet::from_jwks(&test_jwks()).unwrap();
    assert!(
        keys()
            .with_algorithms(&[])
            .unwrap_err()
            .message()
            .contains("at least one")
    );
    let error = keys().with_algorithms(&["HS256"]).unwrap_err();
    assert_eq!(
        error.to_string(),
        "ID token algorithm \"HS256\" cannot be verified; use ES256 or RS256 or \
         ML-DSA-44 or ML-DSA-65 or ML-DSA-87"
    );
    assert_eq!(keys().algorithms(), DEFAULT_ID_TOKEN_ALGORITHMS);
    assert!(keys().is_fixed());
    assert!(format!("{:?}", keys()).contains("fixed: true"));
}

const ML_DSA: [(&str, PublicKeyAlgorithm); 3] = [
    ("ML-DSA-44", PublicKeyAlgorithm::MlDsa44),
    ("ML-DSA-65", PublicKeyAlgorithm::MlDsa65),
    ("ML-DSA-87", PublicKeyAlgorithm::MlDsa87),
];

#[test]
fn an_ml_dsa_token_verifies_only_when_its_level_is_accepted() {
    for (alg, algorithm) in ML_DSA {
        let key = PrivateKey::generate(algorithm).unwrap();
        let jwks = json!({ "keys": [jwk_of(&key, "pq")] });
        let keys = || IdTokenKeySet::from_jwks(&jwks).unwrap();
        let token = sign_with(
            &key,
            &json!({ "alg": alg, "kid": "pq" }),
            &json!({ "sub": "u" }),
        );
        let (claims, verified) =
            block_on(keys().with_algorithms(&[alg]).unwrap().verify(None, &token)).unwrap();
        assert_eq!(
            (claims["sub"].as_str(), verified.as_str()),
            (Some("u"), alg)
        );
        assert!(refused(&keys(), &token).contains("which is not one of ES256, RS256"));

        let mut parts: Vec<&str> = token.split('.').collect();
        let changed = segment(&json!({ "sub": "other" }));
        parts[1] = &changed;
        assert!(
            refused(&keys().with_algorithms(&[alg]).unwrap(), &parts.join("."))
                .contains("did not verify")
        );
    }
}

#[test]
fn an_akp_key_must_name_the_tokens_ml_dsa_level() {
    let key = PrivateKey::generate(PublicKeyAlgorithm::MlDsa44).unwrap();
    let token = sign_with(
        &key,
        &json!({ "alg": "ML-DSA-44", "kid": "pq" }),
        &json!({}),
    );
    for alg in [None, Some("ML-DSA-65"), Some("ES256")] {
        let mut jwk = jwk_of(&key, "pq");
        jwk.as_object_mut().unwrap().remove("alg");
        if let Some(alg) = alg {
            jwk["alg"] = json!(alg);
        }
        let keys = IdTokenKeySet::from_jwks(&json!({ "keys": [jwk] }))
            .unwrap()
            .with_algorithms(&["ML-DSA-44", "ML-DSA-65"])
            .unwrap();
        assert!(
            refused(&keys, &token).contains("has no ML-DSA-44 key"),
            "{alg:?}"
        );
    }
}

#[test]
fn a_fetched_set_is_cached_until_its_ttl() {
    let http = Jwks::serving(&test_jwks());
    let clock = TestClock::new();
    let keys = fetching(&http, &clock);
    assert!(!keys.is_fixed());
    let token = sign_test_id_token(&json!({}));
    block_on(keys.verify(Some(JWKS_URI), &token)).unwrap();
    block_on(keys.verify(Some(JWKS_URI), &token)).unwrap();
    assert_eq!(http.fetches(), 1);
    clock.advance(ID_TOKEN_JWKS_TTL);
    block_on(keys.verify(Some(JWKS_URI), &token)).unwrap();
    assert_eq!(http.fetches(), 2);
}

#[test]
fn an_unknown_kid_fetches_again_at_most_once_per_interval() {
    let http = Jwks::serving(&json!({ "keys": [] }));
    let clock = TestClock::new();
    let keys = fetching(&http, &clock);
    let token = sign_test_id_token(&json!({}));
    assert!(refused(&keys, &token).contains("has no ES256 key"));
    assert_eq!(http.fetches(), 1);
    assert!(refused(&keys, &token).contains("has no ES256 key"));
    assert_eq!(http.fetches(), 1);
    clock.advance(UNKNOWN_KID_REFETCH_INTERVAL);
    assert!(refused(&keys, &token).contains("has no ES256 key"));
    assert_eq!(http.fetches(), 2);
}

#[test]
fn a_rotated_key_is_found_by_the_unknown_kid_fetch() {
    let http = Jwks::new(vec![
        Ok(reply(200, &json!({ "keys": [] }))),
        Ok(reply(200, &test_jwks())),
    ]);
    let clock = TestClock::new();
    let keys = fetching(&http, &clock);
    let token = sign_test_id_token(&json!({}));
    refused(&keys, &token);
    clock.advance(UNKNOWN_KID_REFETCH_INTERVAL);
    assert!(block_on(keys.verify(Some(JWKS_URI), &token)).is_ok());
    assert_eq!(http.fetches(), 2);
}

#[test]
fn a_failed_fetch_refuses_and_is_not_retried_within_the_interval() {
    let http = Jwks::new(vec![
        Ok(reply(503, &json!({}))),
        Ok(reply(200, &test_jwks())),
    ]);
    let clock = TestClock::new();
    let keys = fetching(&http, &clock);
    let token = sign_test_id_token(&json!({}));
    assert!(refused(&keys, &token).contains("responded with HTTP 503"));
    clock.advance(UNKNOWN_KID_REFETCH_INTERVAL - Duration::from_millis(1));
    assert!(refused(&keys, &token).contains("not asking again yet"));
    assert_eq!(http.fetches(), 1);
    clock.advance(Duration::from_millis(1));
    assert!(block_on(keys.verify(Some(JWKS_URI), &token)).is_ok());
}

#[test]
fn transport_failures_and_bad_documents_are_refused() {
    let token = sign_test_id_token(&json!({}));
    let cases: Vec<(Result<Response<Bytes>, HttpError>, &str)> = vec![
        (
            Err(HttpError::ResponseTooLarge {
                limit: MAX_JWKS_BYTES,
            }),
            "exceeded 262144 bytes",
        ),
        (Err(HttpError::Timeout), "could not reach"),
        (
            Ok(Response::new(Bytes::from_static(b"<html>"))),
            "invalid JSON",
        ),
        (
            Ok(reply(
                200,
                &json!({ "keys": vec![json!({}); MAX_JWKS_KEYS + 1] }),
            )),
            "more than 128 keys",
        ),
    ];
    for (outcome, expected) in cases {
        let http = Jwks::new(vec![outcome]);
        let keys = fetching(&http, &TestClock::new());
        let error = block_on(keys.verify(Some(JWKS_URI), &token)).unwrap_err();
        assert!(error.message().contains(expected), "{}", error.message());
        let has_source = std::error::Error::source(&error).is_some();
        assert_eq!(error.into_source().is_some(), has_source);
    }
}

#[test]
fn a_fetched_set_without_a_jwks_uri_has_no_key_source() {
    let http = Jwks::serving(&test_jwks());
    let keys = fetching(&http, &TestClock::new());
    let error = block_on(keys.verify(None, &sign_test_id_token(&json!({})))).unwrap_err();
    assert_eq!(error.kind(), IdTokenRejectedKind::NoKeySource);
    assert_eq!(error.message(), "the test issuer publishes no jwks_uri.");
    assert_eq!(http.fetches(), 0);
}

#[test]
fn measures_an_rsa_modulus_in_bits() {
    assert_eq!(rsa_modulus_bits(&base64url_encode(&[0, 0x80, 0])), 16);
    assert_eq!(rsa_modulus_bits(&base64url_encode(&[0x01, 0])), 9);
    assert_eq!(rsa_modulus_bits(&base64url_encode(&[0; 4])), 0);
    assert_eq!(rsa_modulus_bits("not base64!"), 0);
}

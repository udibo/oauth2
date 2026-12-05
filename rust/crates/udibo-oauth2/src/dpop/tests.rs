#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking"
)]

use crate::error::ServiceError;
use futures_executor::block_on;
use serde_json::json;

use super::*;
use crate::models::Client;
use crate::scope::BasicScope;

const NOW: u64 = 1_700_000_000;
const TOKEN_URL: &str = "https://auth.example.com/token";

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestClient(String);

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = String;
    type Scope = BasicScope;
}

#[derive(Debug)]
struct TestClock(Mutex<SystemTime>);

impl TestClock {
    fn at_millis(millis: u64) -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_millis(millis),
        )))
    }

    fn set_millis(&self, millis: u64) {
        *self.0.lock().unwrap() = SystemTime::UNIX_EPOCH + Duration::from_millis(millis);
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

struct ProofKey {
    key: <Active as Provider>::SigningKey,
    public: Map<String, Value>,
    jkt: String,
}

impl ProofKey {
    fn generate() -> Self {
        let key = Active::generate_signing_key(SignatureAlgorithm::Es256).unwrap();
        let public = jwk_members(&Active::public_jwk(&key));
        let jkt = jwk_thumbprint(&public).unwrap();
        Self { key, public, jkt }
    }

    fn proof(&self, claims: Value, header: Value) -> String {
        let mut full = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.public});
        merge(&mut full, header);
        let mut payload = json!({
            "jti": "proof-1",
            "htm": "POST",
            "htu": TOKEN_URL,
            "iat": NOW,
        });
        merge(&mut payload, claims);
        let input = format!(
            "{}.{}",
            base64url_encode(full.to_string().as_bytes()),
            base64url_encode(payload.to_string().as_bytes())
        );
        let signature = Active::sign(&self.key, input.as_bytes()).unwrap();
        format!("{input}.{}", base64url_encode(&signature))
    }

    fn headers(&self, claims: Value) -> HeaderMap {
        headers_with(&self.proof(claims, json!({})))
    }
}

fn merge(target: &mut Value, changes: Value) {
    let target = target.as_object_mut().unwrap();
    for (name, value) in changes.as_object().unwrap() {
        if value.is_null() {
            target.remove(name);
        } else {
            target.insert(name.clone(), value.clone());
        }
    }
}

fn headers_with(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(DPOP, HeaderValue::from_str(value).unwrap());
    headers
}

fn token_url() -> Url {
    Url::parse(TOKEN_URL).unwrap()
}

fn options() -> DpopOptions<App> {
    let clock = TestClock::at_millis(NOW * 1000);
    DpopOptions::new(MemoryDpopReplayStore::new().with_clock(Arc::clone(&clock))).with_clock(clock)
}

fn verify(
    headers: &HeaderMap,
    options: &DpopOptions<App>,
) -> Result<Option<DpopProof>, OAuth2Error> {
    let url = token_url();
    block_on(verify_dpop_proof(
        headers,
        &DpopProofTarget::new(&Method::POST, &url),
        options,
    ))
}

fn refusal(headers: &HeaderMap) -> String {
    let error = verify(headers, &options()).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidDpopProof);
    error.description().unwrap().to_owned()
}

#[derive(Default)]
struct Recording {
    calls: Mutex<Vec<(String, SystemTime)>>,
}

#[async_trait]
impl DpopReplayStore for Recording {
    async fn spend(&self, key: &str, expires_at: SystemTime) -> Result<bool, ServiceError> {
        self.calls
            .lock()
            .unwrap()
            .push((key.to_owned(), expires_at));
        Ok(true)
    }
}

#[test]
fn returns_none_when_the_request_carries_no_proof() {
    assert_eq!(verify(&HeaderMap::new(), &options()).unwrap(), None);
}

#[test]
fn accepts_a_valid_proof_and_returns_its_key_thumbprint() {
    let key = ProofKey::generate();
    let proof = verify(&key.headers(json!({})), &options())
        .unwrap()
        .unwrap();
    assert_eq!(proof.jkt, key.jkt);
    assert_eq!(proof.jwk, key.public);
}

#[test]
fn matches_htu_after_normalizing_case_default_port_and_query() {
    let key = ProofKey::generate();
    let headers = key.headers(json!({"htu": "HTTPS://Auth.Example.com:443/token?ignored=1#frag"}));
    assert!(verify(&headers, &options()).unwrap().is_some());
}

#[test]
fn refuses_a_proof_with_bad_claims() {
    let cases = [
        (json!({"htm": "GET"}), "DPoP proof htm does not match"),
        (
            json!({"htu": "https://auth.example.com/other"}),
            "DPoP proof htu does not match",
        ),
        (
            json!({"htu": "https://evil.example.com/token"}),
            "DPoP proof htu does not match",
        ),
        (
            json!({"htu": "ftp://auth.example.com/token"}),
            "DPoP proof htu does not match",
        ),
        (json!({"htu": "not a url"}), "DPoP proof htu does not match"),
        (json!({"htu": 7}), "DPoP proof htu does not match"),
        (json!({"jti": ""}), "DPoP proof jti is invalid"),
        (json!({"jti": "j".repeat(257)}), "DPoP proof jti is invalid"),
        (json!({"jti": 7}), "DPoP proof jti is invalid"),
        (
            json!({"iat": NOW - 61}),
            "DPoP proof iat is outside the window",
        ),
        (
            json!({"iat": NOW + 6}),
            "DPoP proof iat is outside the window",
        ),
        (json!({"iat": "now"}), "DPoP proof iat is invalid"),
    ];
    for (claims, reason) in cases {
        let key = ProofKey::generate();
        assert_eq!(refusal(&key.headers(claims.clone())), reason, "{claims}");
    }
}

#[test]
fn accepts_the_edges_of_the_iat_window_and_a_jti_of_256_utf16_units() {
    let key = ProofKey::generate();
    let dpop = options();
    for (jti, iat) in [("a", NOW - 60), ("b", NOW + 5)] {
        let headers = key.headers(json!({"jti": jti, "iat": iat}));
        assert!(verify(&headers, &dpop).unwrap().is_some(), "{iat}");
    }
    let headers = key.headers(json!({"jti": "é".repeat(256)}));
    assert!(verify(&headers, &dpop).unwrap().is_some());
}

#[test]
fn honours_a_configured_iat_window() {
    let key = ProofKey::generate();
    let wide = options()
        .with_max_age(Duration::from_secs(120))
        .with_max_future(Duration::from_secs(30));
    for (jti, iat) in [("old", NOW - 100), ("future", NOW + 20)] {
        let headers = key.headers(json!({"jti": jti, "iat": iat}));
        assert!(verify(&headers, &wide).unwrap().is_some(), "{iat}");
    }
}

#[test]
fn uses_the_fallback_clock_only_when_the_options_name_none() {
    let key = ProofKey::generate();
    let url = token_url();
    let target = DpopProofTarget::new(&Method::POST, &url);
    let unclocked = DpopOptions::<App>::new(MemoryDpopReplayStore::new());
    let at_now = TestClock::at_millis(NOW * 1000);
    let proof = block_on(verify_with_clock(
        &key.headers(json!({})),
        &target,
        &unclocked,
        at_now.as_ref(),
    ));
    assert!(proof.unwrap().is_some());

    let far_later = TestClock::at_millis((NOW + 3600) * 1000);
    let proof = block_on(verify_with_clock(
        &key.headers(json!({"jti": "other"})),
        &target,
        &options(),
        far_later.as_ref(),
    ));
    assert!(proof.unwrap().is_some());
}

#[test]
fn refuses_a_proof_header_with_a_bad_typ_alg_or_jwk() {
    let cases = [
        (json!({"typ": "JWT"}), "DPoP proof typ must be dpop+jwt"),
        (json!({"typ": null}), "DPoP proof typ must be dpop+jwt"),
        (json!({"alg": "RS256"}), "DPoP proof alg must be ES256"),
        (json!({"jwk": null}), "DPoP proof jwk is missing"),
        (json!({"jwk": []}), "DPoP proof jwk is missing"),
        (
            json!({"jwk": {"kty": "RSA", "n": "AQAB", "e": "AQAB"}}),
            "DPoP proof jwk must be a P-256 EC key",
        ),
        (
            json!({"jwk": {"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"}}),
            "DPoP proof jwk must be a P-256 EC key",
        ),
    ];
    for (header, reason) in cases {
        let key = ProofKey::generate();
        let headers = headers_with(&key.proof(json!({}), header.clone()));
        assert_eq!(refusal(&headers), reason, "{header}");
    }
}

#[test]
fn refuses_a_jwk_that_carries_a_private_member() {
    let key = ProofKey::generate();
    for member in PRIVATE_JWK_MEMBERS {
        let mut jwk = key.public.clone();
        jwk.insert(member.into(), json!("secret"));
        let headers = headers_with(&key.proof(json!({}), json!({"jwk": jwk})));
        assert_eq!(
            refusal(&headers),
            "DPoP proof jwk must be a public key",
            "{member}"
        );
    }
}

#[test]
fn refuses_a_proof_signed_by_another_key_than_its_jwk() {
    let key = ProofKey::generate();
    let other = ProofKey::generate();
    let headers = headers_with(&other.proof(json!({}), json!({"jwk": key.public})));
    assert_eq!(refusal(&headers), "DPoP proof signature is invalid");
}

#[test]
fn refuses_a_jwk_that_cannot_be_imported() {
    let key = ProofKey::generate();
    let jwk = json!({"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"});
    let headers = headers_with(&key.proof(json!({}), json!({"jwk": jwk})));
    assert_eq!(refusal(&headers), "DPoP proof signature is invalid");
}

#[test]
fn refuses_anything_but_a_single_compact_jws() {
    let long = format!("{}.b.c", "a".repeat(8 * 1024));
    for value in [
        "a.b.c, d.e.f",
        "not-a-jws",
        "a.b",
        "a..c",
        "a.b.c.d",
        "a=.b.c",
        long.as_str(),
    ] {
        assert_eq!(
            refusal(&headers_with(value)),
            "DPoP proof must be a single compact JWS",
            "{value}"
        );
    }
    let key = ProofKey::generate();
    let mut headers = key.headers(json!({}));
    headers.append(
        DPOP,
        HeaderValue::from_str(&key.proof(json!({"jti": "2"}), json!({}))).unwrap(),
    );
    assert_eq!(refusal(&headers), "DPoP proof must be a single compact JWS");
    let mut headers = HeaderMap::new();
    headers.insert(DPOP, HeaderValue::from_bytes(b"\xff.b.c").unwrap());
    assert_eq!(refusal(&headers), "DPoP proof must be a single compact JWS");
}

#[test]
fn refuses_a_header_segment_that_is_not_a_json_object() {
    for segment in ["bm90IGpzb24", &base64url_encode(b"[]")] {
        assert_eq!(
            refusal(&headers_with(&format!("{segment}.e30.c2ln"))),
            "DPoP proof is not a JSON JWS"
        );
    }
}

#[test]
fn spends_a_proof_once() {
    let key = ProofKey::generate();
    let headers = key.headers(json!({}));
    let dpop = options();
    assert!(verify(&headers, &dpop).unwrap().is_some());
    let error = verify(&headers, &dpop).unwrap_err();
    assert_eq!(error.description(), Some("DPoP proof was already used"));
}

#[test]
fn spends_the_key_and_jti_until_a_minute_after_the_window_closes() {
    let key = ProofKey::generate();
    let store = Arc::new(Recording::default());
    let dpop =
        DpopOptions::<App>::new(Arc::clone(&store)).with_clock(TestClock::at_millis(NOW * 1000));
    verify(&key.headers(json!({"jti": "proof-1"})), &dpop).unwrap();
    assert_eq!(
        *store.calls.lock().unwrap(),
        vec![(
            format!("{}:proof-1", key.jkt),
            SystemTime::UNIX_EPOCH + Duration::from_secs(NOW + 120)
        )]
    );
}

#[test]
fn refuses_a_replay_at_the_last_instant_of_the_window() {
    let key = ProofKey::generate();
    let clock = TestClock::at_millis(NOW * 1000);
    let dpop = DpopOptions::<App>::new(MemoryDpopReplayStore::new().with_clock(Arc::clone(&clock)))
        .with_clock(Arc::clone(&clock));
    let headers = key.headers(json!({}));
    verify(&headers, &dpop).unwrap();
    clock.set_millis((NOW + 60) * 1000);
    let error = verify(&headers, &dpop).unwrap_err();
    assert_eq!(error.description(), Some("DPoP proof was already used"));
}

#[test]
fn does_not_spend_a_proof_that_fails_another_check() {
    let key = ProofKey::generate();
    let store = Arc::new(Recording::default());
    let dpop =
        DpopOptions::<App>::new(Arc::clone(&store)).with_clock(TestClock::at_millis(NOW * 1000));
    verify(&key.headers(json!({"htm": "GET"})), &dpop).unwrap_err();
    assert!(store.calls.lock().unwrap().is_empty());
}

#[test]
fn requires_the_hash_of_the_presented_access_token() {
    let key = ProofKey::generate();
    let url = token_url();
    let target = DpopProofTarget::new(&Method::POST, &url).with_access_token("token-1");
    let ath = |token: &str| base64url_encode(&sha256(token.as_bytes()));
    let dpop = options();
    let valid = key.headers(json!({"ath": ath("token-1")}));
    assert!(
        block_on(verify_dpop_proof(&valid, &target, &dpop))
            .unwrap()
            .is_some()
    );
    for claims in [
        json!({"jti": "2"}),
        json!({"jti": "3", "ath": ath("token-2")}),
    ] {
        let error = block_on(verify_dpop_proof(&key.headers(claims), &target, &dpop)).unwrap_err();
        assert_eq!(error.description(), Some("DPoP proof ath does not match"));
    }
}

struct Nonces;

#[async_trait]
impl DpopNonceOptions<App> for Nonces {
    async fn issue(&self) -> Result<String, ServiceError> {
        Ok("nonce-2".into())
    }

    async fn check(&self, nonce: &str) -> Result<bool, ServiceError> {
        Ok(nonce == "nonce-1")
    }
}

#[test]
fn asks_for_the_server_nonce_when_a_proof_lacks_a_current_one() {
    let key = ProofKey::generate();
    let url = token_url();
    let target = DpopProofTarget::new(&Method::POST, &url).with_nonce_required(true);
    let dpop = options().with_nonce(Nonces);
    for claims in [json!({}), json!({"nonce": "stale"}), json!({"nonce": 5})] {
        let error = block_on(verify_dpop_proof(&key.headers(claims), &target, &dpop)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::UseDpopNonce);
        assert_eq!(error.headers().get(DPOP_NONCE).unwrap(), "nonce-2");
    }
    let current = key.headers(json!({"nonce": "nonce-1"}));
    assert!(
        block_on(verify_dpop_proof(&current, &target, &dpop))
            .unwrap()
            .is_some()
    );
}

#[test]
fn ignores_nonces_when_the_target_does_not_require_one() {
    let key = ProofKey::generate();
    assert!(
        verify(&key.headers(json!({})), &options().with_nonce(Nonces))
            .unwrap()
            .is_some()
    );
}

#[test]
fn requires_a_nonce_for_every_client_by_default() {
    assert!(block_on(Nonces.required(Some(&TestClient("web".into())))).unwrap());
    assert!(block_on(Nonces.required(None)).unwrap());
}

#[test]
fn memory_store_spends_a_key_once_until_it_expires() {
    let clock = TestClock::at_millis(NOW * 1000);
    let store = MemoryDpopReplayStore::new().with_clock(Arc::clone(&clock));
    let expires_at = SystemTime::UNIX_EPOCH + Duration::from_millis(NOW * 1000 + 1000);
    assert!(block_on(store.spend("key", expires_at)).unwrap());
    assert!(!block_on(store.spend("key", expires_at)).unwrap());
    assert!(block_on(store.spend("other", expires_at)).unwrap());
    clock.set_millis(NOW * 1000 + 1000);
    let later = expires_at + Duration::from_secs(1);
    assert!(block_on(store.spend("key", later)).unwrap());
    assert!(format!("{store:?}").contains("MemoryDpopReplayStore"));
}

#[test]
fn describes_options_without_their_stores() {
    let debug = format!("{:?}", options().with_nonce(Nonces).clone());
    assert!(debug.contains("max_age") && debug.contains("nonce: true"));
    assert!(options().nonce().is_none() && options().clock().is_some());
    assert_eq!(DPOP_SIGNING_ALGORITHMS, ["ES256"]);
}

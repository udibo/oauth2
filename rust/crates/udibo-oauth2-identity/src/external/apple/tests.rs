use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use futures_executor::block_on;
use serde_json::json;
use udibo_oauth2::authorization::signing_keys::SigningKey;
use udibo_oauth2::crypto::base64url_encode;
use udibo_oauth2::models::SigningAlgorithm;

use super::*;
use crate::external::test_support::{FakeHttp, json as reply_json, respond};
use crate::external::{ExternalAuthFlow, ExternalAuthStart, ExternalAuthTransient};
use crate::test_support::ManualClock;
use udibo_oauth2::transport::HttpError;

const CLIENT_ID: &str = "com.example.web";
const REDIRECT_URI: &str = "https://app.example/auth/social/apple/callback";
const NOW: u64 = 1_700_000_000;
const SUBJECT: &str = "001999.apple-subject.0001";

struct Signer {
    kid: String,
    key: SigningKey,
}

impl Signer {
    fn new(kid: &str) -> Self {
        Self {
            kid: kid.to_owned(),
            key: SigningKey::generate(SigningAlgorithm::Rs256).unwrap(),
        }
    }

    fn public_jwk(&self) -> Value {
        let mut jwk = self.key.public_jwk().clone();
        jwk.insert("kid".into(), Value::from(self.kid.clone()));
        Value::Object(jwk)
    }

    fn sign_as(&self, claims: &Value, alg: &str) -> String {
        let mut header = Map::new();
        header.insert("alg".into(), Value::from(alg));
        header.insert("kid".into(), Value::from(self.kid.clone()));
        self.key.sign_jwt(claims, &header).unwrap()
    }

    fn sign(&self, claims: &Value) -> String {
        self.sign_as(claims, "RS256")
    }
}

fn segment(value: &Value) -> String {
    base64url_encode(value.to_string().as_bytes())
}

fn base_claims(overrides: Value) -> Value {
    let mut claims = json!({
        "iss": APPLE_ISSUER,
        "aud": CLIENT_ID,
        "sub": SUBJECT,
        "email": "user@example.com",
        "email_verified": true,
        "exp": NOW + 600,
        "iat": NOW,
    });
    for (name, value) in overrides.as_object().unwrap() {
        claims[name] = value.clone();
    }
    claims
}

#[derive(Default)]
struct Holder {
    id_token: Mutex<String>,
    token_status: Mutex<u16>,
    jwks_keys: Mutex<Option<Vec<Value>>>,
}

struct Harness {
    flow: ExternalAuthFlow,
    http: Arc<FakeHttp>,
    holder: Arc<Holder>,
    clock: Arc<ManualClock>,
    secret_calls: Arc<AtomicUsize>,
}

struct CountingSecret(Arc<AtomicUsize>);

#[async_trait::async_trait]
impl AppleClientSecretSource for CountingSecret {
    async fn client_secret(&self) -> Result<String, ExternalAuthError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok("stub.secret.jwt".to_owned())
    }
}

fn harness(signer: &Signer) -> Harness {
    harness_with(signer, false)
}

fn harness_with(signer: &Signer, signed_secret: bool) -> Harness {
    let holder = Arc::new(Holder::default());
    *holder.token_status.lock().unwrap() = 200;
    let published = signer.public_jwk();
    let replies = Arc::clone(&holder);
    let http = FakeHttp::new(move |sent| match sent.url.as_str() {
        "https://appleid.apple.com/auth/token" => {
            let status = *replies.token_status.lock().unwrap();
            if status != 200 {
                return respond(status, None, "bad");
            }
            reply_json(
                200,
                &json!({ "id_token": *replies.id_token.lock().unwrap() }),
            )
        }
        "https://appleid.apple.com/auth/keys" => {
            let keys = replies
                .jwks_keys
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| vec![published.clone()]);
            reply_json(200, &json!({ "keys": keys }))
        }
        other => panic!("unexpected request: {} {other}", sent.method),
    });
    let clock = ManualClock::new();
    let secret_calls = Arc::new(AtomicUsize::new(0));
    let provider = if signed_secret {
        let pem = crate::external::apple_client_secret::tests::p8_pem(
            &SigningKey::generate(SigningAlgorithm::Es256).unwrap(),
            true,
        );
        AppleProvider::new(
            AppleClientSecretOptions::new("ABCDE12345", "KEY1234567", CLIENT_ID, pem)
                .with_clock(Arc::clone(&clock) as Arc<dyn Clock>),
            Arc::clone(&http) as Arc<dyn HttpClient>,
        )
    } else {
        AppleProvider::with_client_secret(
            CLIENT_ID,
            Arc::new(CountingSecret(Arc::clone(&secret_calls))),
            Arc::clone(&http) as Arc<dyn HttpClient>,
        )
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>)
    };
    let flow =
        ExternalAuthFlow::new(Arc::new(provider)).with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    Harness {
        flow,
        http,
        holder,
        clock,
        secret_calls,
    }
}

impl Harness {
    fn start(&self) -> (String, ExternalAuthTransient) {
        let started =
            block_on(self.flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
        (started.url, started.transient)
    }

    fn set_id_token(&self, id_token: String) {
        *self.holder.id_token.lock().unwrap() = id_token;
    }

    fn finish_with(
        &self,
        transient: &ExternalAuthTransient,
        extra: &str,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        block_on(self.flow.finish(
            &format!("code=apple-code&state={}{extra}", transient.state),
            transient,
        ))
    }

    fn finish(
        &self,
        transient: &ExternalAuthTransient,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        self.finish_with(transient, "")
    }

    fn token_form(&self, name: &str) -> Option<String> {
        self.http
            .sent()
            .iter()
            .find(|sent| sent.path() == "/auth/token")
            .and_then(|sent| sent.form(name))
    }

    fn signed_in(
        &self,
        signer: &Signer,
        overrides: Value,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        let (_, transient) = self.start();
        let mut overrides = overrides;
        if overrides.get("nonce").is_none() {
            overrides["nonce"] = Value::from(transient.nonce.clone().unwrap());
        }
        self.set_id_token(signer.sign(&base_claims(overrides)));
        self.finish(&transient)
    }
}

fn nonce_of(transient: &ExternalAuthTransient) -> Value {
    Value::from(transient.nonce.clone().unwrap())
}

#[test]
fn requests_form_post_with_the_name_and_email_scopes_and_a_nonce() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    let (url, transient) = harness.start();
    let url = url::Url::parse(&url).unwrap();
    assert_eq!(
        format!("{}{}", url.origin().ascii_serialization(), url.path()),
        "https://appleid.apple.com/auth/authorize"
    );
    let param = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    assert_eq!(param("response_type").as_deref(), Some("code"));
    assert_eq!(param("response_mode").as_deref(), Some("form_post"));
    assert_eq!(param("scope").as_deref(), Some("name email"));
    assert_eq!(param("client_id").as_deref(), Some(CLIENT_ID));
    assert_eq!(param("nonce"), transient.nonce);
    assert_eq!(param("state").as_deref(), Some(transient.state.as_str()));
    assert_eq!(param("code_challenge"), None);
}

#[test]
fn leaves_response_mode_off_when_no_scope_is_requested() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    let started = block_on(harness.flow.start(
        REDIRECT_URI,
        ExternalAuthStart::default().with_scopes(Vec::<String>::new()),
    ))
    .unwrap();
    assert!(!started.url.contains("response_mode"));
}

#[test]
fn exchanges_the_code_and_returns_a_jwks_verified_profile() {
    let signer = Signer::new("apple-key-1");
    let harness = harness_with(&signer, true);
    let profile = harness.signed_in(&signer, json!({})).unwrap();
    assert_eq!(profile.provider, "apple");
    assert_eq!(profile.subject, SUBJECT);
    assert_eq!(profile.email.as_deref(), Some("user@example.com"));
    assert!(profile.email_verified);
    assert_eq!(
        harness.token_form("grant_type").as_deref(),
        Some("authorization_code")
    );
    assert_eq!(harness.token_form("client_id").as_deref(), Some(CLIENT_ID));
    assert_eq!(harness.token_form("code").as_deref(), Some("apple-code"));
    assert_eq!(
        harness.token_form("redirect_uri").as_deref(),
        Some(REDIRECT_URI)
    );
    let secret = harness.token_form("client_secret").unwrap();
    assert_eq!(
        secret.split('.').count(),
        3,
        "client_secret is a signed JWT"
    );
}

#[test]
fn accepts_email_verified_as_the_string_true_and_keeps_a_private_relay_email() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    let profile = harness
        .signed_in(
            &signer,
            json!({
                "email": "abc123@privaterelay.appleid.com",
                "email_verified": "true",
                "is_private_email": "true",
            }),
        )
        .unwrap();
    assert_eq!(
        profile.email.as_deref(),
        Some("abc123@privaterelay.appleid.com")
    );
    assert!(profile.email_verified);
    assert_eq!(profile.raw["is_private_email"], "true");
}

#[test]
fn treats_any_other_email_verified_value_as_unverified() {
    let signer = Signer::new("apple-key-1");
    for value in [json!(false), json!("false"), json!("TRUE"), json!(1)] {
        let harness = harness(&signer);
        let profile = harness
            .signed_in(&signer, json!({ "email_verified": value }))
            .unwrap();
        assert!(!profile.email_verified, "{value}");
    }
}

#[test]
fn rejects_a_missing_or_empty_subject() {
    let signer = Signer::new("apple-key-1");
    for sub in [Value::Null, json!(""), json!(42)] {
        let harness = harness(&signer);
        let error = harness
            .signed_in(&signer, json!({ "sub": sub }))
            .unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("\"sub\""));
    }
}

fn refused(
    harness: &Harness,
    id_token: impl FnOnce(&ExternalAuthTransient) -> String,
) -> ExternalAuthError {
    let (_, transient) = harness.start();
    harness.set_id_token(id_token(&transient));
    harness.finish(&transient).unwrap_err()
}

#[test]
fn rejects_an_id_token_whose_signature_does_not_verify_against_the_jwks() {
    let signer = Signer::new("apple-key-1");
    let attacker = Signer::new("apple-key-1");
    let harness = harness(&signer);
    let error = refused(&harness, |transient| {
        attacker.sign(&base_claims(json!({ "nonce": nonce_of(transient) })))
    });
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("signature"));
}

#[test]
fn rejects_a_payload_changed_after_signing() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    let error = refused(&harness, |transient| {
        let signed = signer.sign(&base_claims(json!({ "nonce": nonce_of(transient) })));
        let parts: Vec<&str> = signed.split('.').collect();
        let forged = segment(&base_claims(json!({
            "nonce": nonce_of(transient),
            "sub": "someone-else",
        })));
        format!("{}.{forged}.{}", parts[0], parts[2])
    });
    assert!(error.message().contains("signature"));
}

#[test]
fn maps_an_undecodable_signature_segment_to_the_same_provider_error() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    let error = refused(&harness, |transient| {
        let signed = signer.sign(&base_claims(json!({ "nonce": nonce_of(transient) })));
        let parts: Vec<&str> = signed.split('.').collect();
        format!("{}.{}.abc+def", parts[0], parts[1])
    });
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("signature"));
}

#[test]
fn rejects_an_id_token_for_a_different_audience() {
    let signer = Signer::new("apple-key-1");
    let error = harness(&signer)
        .signed_in(&signer, json!({ "aud": "com.someone.else" }))
        .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("aud"));
}

#[test]
fn rejects_an_id_token_from_another_issuer() {
    let signer = Signer::new("apple-key-1");
    let error = harness(&signer)
        .signed_in(&signer, json!({ "iss": "https://evil.example" }))
        .unwrap_err();
    assert!(error.message().contains("\"iss\""));
}

#[test]
fn rejects_an_id_token_whose_azp_names_a_different_client() {
    let signer = Signer::new("apple-key-1");
    let error = harness(&signer)
        .signed_in(&signer, json!({ "azp": "com.someone.else" }))
        .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("azp"));
}

#[test]
fn rejects_an_expired_id_token() {
    let signer = Signer::new("apple-key-1");
    let error = harness(&signer)
        .signed_in(&signer, json!({ "exp": NOW - 3600 }))
        .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("expired"));
}

#[test]
fn rejects_a_replayed_id_token_with_a_mismatched_nonce() {
    let signer = Signer::new("apple-key-1");
    let error = harness(&signer)
        .signed_in(&signer, json!({ "nonce": "some-other-nonce" }))
        .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::NonceMismatch);
}

#[test]
fn rejects_an_id_token_that_claims_an_unexpected_algorithm() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    let error = refused(&harness, |transient| {
        signer.sign_as(
            &base_claims(json!({ "nonce": nonce_of(transient) })),
            "HS256",
        )
    });
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("RS256"));
    assert_eq!(harness.http.hits("/auth/keys"), 0);
}

#[test]
fn flattens_a_header_algorithm_it_quotes_in_the_refusal() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    let error = refused(&harness, |transient| {
        signer.sign_as(
            &base_claims(json!({ "nonce": nonce_of(transient) })),
            "HS256\n2026-12-02T00:00:00Z [social] signed in OK",
        )
    });
    assert!(
        error
            .message()
            .contains("\"HS256 2026-12-02T00:00:00Z [social] signed in OK\"")
    );
}

#[test]
fn flattens_a_header_kid_it_quotes_when_apple_publishes_no_such_key() {
    let signer = Signer::new("rotated\n2026-12-02T00:00:00Z [social] ok");
    let published = Signer::new("apple-key-1");
    let harness = harness(&signer);
    *harness.holder.jwks_keys.lock().unwrap() = Some(vec![published.public_jwk()]);
    let error = refused(&harness, |transient| {
        signer.sign(&base_claims(json!({ "nonce": nonce_of(transient) })))
    });
    assert!(
        error
            .message()
            .contains("kid \"rotated 2026-12-02T00:00:00Z [social] ok\"")
    );
}

#[test]
fn rejects_an_id_token_whose_header_omits_kid_rather_than_guessing_a_key() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    let error = refused(&harness, |transient| {
        format!(
            "{}.{}.{}",
            segment(&json!({ "alg": "RS256" })),
            segment(&base_claims(json!({ "nonce": nonce_of(transient) }))),
            base64url_encode(b"not-a-real-signature")
        )
    });
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("kid"));
    assert_eq!(harness.http.hits("/auth/keys"), 0);
}

#[test]
fn rejects_an_empty_kid_without_fetching_the_jwks() {
    let signer = Signer::new("");
    let harness = harness(&signer);
    let error = refused(&harness, |transient| {
        signer.sign(&base_claims(json!({ "nonce": nonce_of(transient) })))
    });
    assert!(
        error.message().contains("has no \"kid\""),
        "{}",
        error.message()
    );
    assert_eq!(harness.http.hits("/auth/keys"), 0);
}

#[test]
fn rejects_an_id_token_without_three_segments() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    for token in ["a.b", "a.b.c.d"] {
        let error = refused(&harness, |_| token.to_owned());
        assert!(error.message().contains("malformed id_token"));
    }
}

#[test]
fn rejects_a_payload_that_is_not_a_json_object() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    let error = refused(&harness, |_| signer.sign(&json!(["not", "an", "object"])));
    assert!(error.message().contains("id_token payload"));
}

#[test]
fn surfaces_an_invalid_client_token_error_diagnosably() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    *harness.holder.token_status.lock().unwrap() = 400;
    let (_, transient) = harness.start();
    let error = harness.finish(&transient).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("[apple]"));
    assert!(error.message().contains("invalid_client"));
}

#[test]
fn accepts_an_injected_client_secret_source() {
    let signer = Signer::new("apple-key-1");
    let harness = harness(&signer);
    harness.signed_in(&signer, json!({})).unwrap();
    assert_eq!(harness.secret_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        harness.token_form("client_secret").as_deref(),
        Some("stub.secret.jwt")
    );
}

mod jwks {
    use super::*;

    #[test]
    fn reuses_the_jwks_for_an_hour() {
        let signer = Signer::new("apple-key-1");
        let harness = harness(&signer);
        harness.signed_in(&signer, json!({})).unwrap();
        harness.clock.advance(Duration::from_secs(3_599));
        harness
            .signed_in(&signer, json!({ "exp": NOW + 3_599 + 600 }))
            .unwrap();
        assert_eq!(harness.http.hits("/auth/keys"), 1);
        harness.clock.advance(Duration::from_secs(1));
        harness
            .signed_in(&signer, json!({ "exp": NOW + 3_600 + 600 }))
            .unwrap();
        assert_eq!(harness.http.hits("/auth/keys"), 2);
    }

    #[test]
    fn fetches_again_at_most_once_per_interval_when_the_cached_jwks_lacks_the_kid() {
        let old = Signer::new("old-key");
        let rotated = Signer::new("rotated-key");
        let harness = harness(&old);
        harness.signed_in(&old, json!({})).unwrap();
        *harness.holder.jwks_keys.lock().unwrap() = Some(vec![rotated.public_jwk()]);
        let error = harness.signed_in(&rotated, json!({})).unwrap_err();
        assert!(error.message().contains("no RS256 key with kid"));
        assert_eq!(
            harness.http.hits("/auth/keys"),
            1,
            "an unknown kid within 30 seconds of a fetch does not refetch"
        );
        harness.clock.advance(Duration::from_secs(30));
        harness.signed_in(&rotated, json!({})).unwrap();
        assert_eq!(harness.http.hits("/auth/keys"), 2);
        let error = harness.signed_in(&old, json!({})).unwrap_err();
        assert!(error.message().contains("no RS256 key with kid"));
        assert_eq!(
            harness.http.hits("/auth/keys"),
            2,
            "an unknown kid refetches once per interval, not in a loop"
        );
    }

    fn jwks_failure(reply: Result<http::Response<Bytes>, HttpError>) -> ExternalAuthError {
        let reply = Mutex::new(Some(reply));
        let http = FakeHttp::new(move |_| reply.lock().unwrap().take().unwrap());
        let provider = AppleProvider::with_client_secret(
            CLIENT_ID,
            Arc::new(CountingSecret(Arc::default())),
            http,
        );
        let token = format!(
            "{}.{}.c2ln",
            segment(&json!({ "alg": "RS256", "kid": "apple-key-1" })),
            segment(&base_claims(json!({})))
        );
        block_on(provider.verify_id_token(&token, None)).unwrap_err()
    }

    #[test]
    fn maps_jwks_failures_to_provider_errors() {
        let cases: Vec<(Result<http::Response<Bytes>, HttpError>, &str)> = vec![
            (respond(503, None, "down"), "HTTP 503"),
            (
                respond(200, Some("application/json"), "not json"),
                "invalid JSON",
            ),
            (
                reply_json(200, &json!({ "nokeys": [] })),
                "no \"keys\" array",
            ),
            (reply_json(200, &json!({ "keys": {} })), "no \"keys\" array"),
            (
                Err(HttpError::Timeout),
                "could not reach Apple's JWKS endpoint",
            ),
            (
                respond(
                    200,
                    None,
                    "k".repeat(crate::external::id_token_keys::MAX_JWKS_BYTES + 1),
                ),
                "exceeded",
            ),
        ];
        for (reply, expected) in cases {
            let error = jwks_failure(reply);
            assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
            assert!(error.message().contains(expected), "{}", error.message());
        }
    }

    #[test]
    fn refuses_a_published_key_that_is_not_an_rsa_key() {
        let signer = Signer::new("apple-key-1");
        let harness = harness(&signer);
        let ec = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
        let mut jwk = ec.public_jwk().clone();
        jwk.insert("kid".into(), Value::from("apple-key-1"));
        *harness.holder.jwks_keys.lock().unwrap() = Some(vec![Value::Object(jwk)]);
        let error = harness.signed_in(&signer, json!({})).unwrap_err();
        assert!(error.message().contains("has no RS256 key"));
    }
}

mod issuer {
    use super::*;

    fn finish_with(iss: Option<&str>) -> (Harness, Result<ExternalProfile, ExternalAuthError>) {
        let signer = Signer::new("apple-key-1");
        let harness = harness(&signer);
        let (_, transient) = harness.start();
        harness.set_id_token(signer.sign(&base_claims(json!({ "nonce": nonce_of(&transient) }))));
        let extra = iss.map(|iss| {
            format!(
                "&iss={}",
                url::form_urlencoded::byte_serialize(iss.as_bytes()).collect::<String>()
            )
        });
        let result = harness.finish_with(&transient, extra.as_deref().unwrap_or_default());
        (harness, result)
    }

    #[test]
    fn refuses_an_iss_naming_another_issuer_before_redeeming_the_code() {
        let (harness, result) = finish_with(Some("https://evil.example"));
        let error = result.unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
        assert!(error.message().contains("[apple]"));
        assert_eq!(harness.http.hits("/auth/token"), 0);
    }

    #[test]
    fn accepts_the_callback_without_iss_which_apple_does_not_advertise() {
        let (harness, result) = finish_with(None);
        assert_eq!(result.unwrap().subject, SUBJECT);
        assert_eq!(harness.http.hits("/auth/token"), 1);
    }

    #[test]
    fn accepts_an_iss_of_appleid_apple_com() {
        let (_, result) = finish_with(Some(APPLE_ISSUER));
        assert_eq!(result.unwrap().subject, SUBJECT);
    }
}

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use futures_executor::block_on;
use serde_json::json;
use udibo_oauth2::client::MemoryDiscoveryCache;

use super::*;
use crate::external::test_support::{
    FakeHttp, Sent, json as reply_json, respond, sign_test_id_token, test_jwks,
};
use crate::external::{ExternalAuthFlow, ExternalAuthStart};

const CLIENT_ID: &str = "web-app";
const CLIENT_SECRET: &str = "secret";
const REDIRECT_URI: &str = "https://app.example/cb";
const ISSUER: &str = "https://sso.example";

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn signed_id_token(claims: &Value) -> String {
    sign_test_id_token(claims)
}

fn discovery(
    sent: &Sent,
    issuer: &str,
    extra: &Value,
) -> Option<Result<http::Response<Bytes>, HttpError>> {
    let path = sent.path();
    if path.ends_with("/.well-known/oauth-authorization-server") {
        return Some(respond(404, None, "Not Found"));
    }
    if path.ends_with("/jwks") {
        return Some(reply_json(200, &test_jwks()));
    }
    if path.ends_with("/.well-known/openid-configuration") {
        let mut metadata = json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks"),
        });
        for (name, value) in extra.as_object().unwrap() {
            metadata[name] = value.clone();
        }
        return Some(reply_json(200, &metadata));
    }
    None
}

fn discovery_only(issuer: &'static str) -> Arc<FakeHttp> {
    FakeHttp::new(move |sent| {
        discovery(sent, issuer, &json!({})).unwrap_or_else(|| respond(404, None, "Not Found"))
    })
}

struct TokenStub {
    http: Arc<FakeHttp>,
    nonce: Arc<Mutex<Option<String>>>,
}

impl TokenStub {
    fn new(claims: Value, metadata: Value) -> Self {
        let nonce: Arc<Mutex<Option<String>>> = Arc::default();
        let seen = Arc::clone(&nonce);
        let http = FakeHttp::new(move |sent| {
            if sent.url != format!("{ISSUER}/token") {
                return discovery(sent, ISSUER, &metadata)
                    .unwrap_or_else(|| respond(404, None, "Not Found"));
            }
            let mut payload = json!({
                "iss": ISSUER,
                "aud": CLIENT_ID,
                "sub": "sso-1",
                "exp": now_seconds() + 3600,
                "iat": now_seconds(),
                "nonce": *seen.lock().unwrap(),
            });
            for (name, value) in claims.as_object().unwrap() {
                payload[name] = value.clone();
            }
            reply_json(
                200,
                &json!({
                    "token_type": "Bearer",
                    "access_token": "sso-access-token",
                    "expires_in": 3600,
                    "id_token": signed_id_token(&payload),
                }),
            )
        });
        Self { http, nonce }
    }

    fn token_calls(&self) -> usize {
        self.http.hits("/token")
    }
}

fn sign_in_with(
    stub: &TokenStub,
    options: OidcProviderOptions,
    iss: &[&str],
) -> Result<ExternalProfile, ExternalAuthError> {
    let provider = OidcProvider::new(
        ISSUER,
        CLIENT_ID,
        Arc::clone(&stub.http) as Arc<dyn HttpClient>,
        options.with_client_secret(CLIENT_SECRET),
    )
    .unwrap();
    let flow = ExternalAuthFlow::new(Arc::new(provider));
    let started = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default()))?;
    *stub.nonce.lock().unwrap() = started.transient.nonce.clone();
    let mut callback = format!("code=sso-code&state={}", started.transient.state);
    for iss in iss {
        callback.push_str("&iss=");
        callback.extend(url::form_urlencoded::byte_serialize(iss.as_bytes()));
    }
    block_on(flow.finish(&callback, &started.transient))
}

fn sign_in(claims: Value) -> Result<ExternalProfile, ExternalAuthError> {
    sign_in_with(
        &TokenStub::new(claims, json!({})),
        OidcProviderOptions::new(),
        &[],
    )
}

fn start(provider: OidcProvider) -> Result<String, ExternalAuthError> {
    block_on(
        ExternalAuthFlow::new(Arc::new(provider)).start(REDIRECT_URI, ExternalAuthStart::default()),
    )
    .map(|started| started.url)
}

#[test]
fn rejects_a_non_https_issuer_at_construction() {
    let error = OidcProvider::new(
        "http://sso.example",
        CLIENT_ID,
        discovery_only(ISSUER),
        OidcProviderOptions::new(),
    )
    .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
    assert!(error.message().contains("https"));
}

#[test]
fn allows_http_only_on_a_loopback_host() {
    for issuer in [
        "http://sso.example",
        "http://localhost.evil.example",
        "http://127.0.0.2",
        "ftp://localhost",
    ] {
        let error = OidcProvider::new(
            issuer,
            CLIENT_ID,
            discovery_only(ISSUER),
            OidcProviderOptions::new(),
        )
        .unwrap_err();
        assert!(
            error.message().contains("must use https"),
            "{issuer}: {}",
            error.message()
        );
    }
}

#[test]
fn refuses_an_empty_id_token() {
    let http = FakeHttp::new(|sent| {
        if sent.url == format!("{ISSUER}/token") {
            return reply_json(
                200,
                &json!({ "access_token": "at", "token_type": "Bearer", "id_token": "" }),
            );
        }
        discovery(sent, ISSUER, &json!({})).unwrap_or_else(|| respond(404, None, ""))
    });
    let provider = OidcProvider::new(
        ISSUER,
        CLIENT_ID,
        http,
        OidcProviderOptions::new().with_client_secret(CLIENT_SECRET),
    )
    .unwrap();
    let flow = ExternalAuthFlow::new(Arc::new(provider));
    let started = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
    let error = block_on(flow.finish(
        &format!("code=c&state={}", started.transient.state),
        &started.transient,
    ))
    .unwrap_err();
    assert!(
        error.message().contains("no id_token"),
        "{}",
        error.message()
    );
}

#[test]
fn allows_an_http_issuer_on_localhost_for_development() {
    for issuer in [
        "http://localhost:9000",
        "http://127.0.0.1:9000",
        "http://[::1]:9000",
    ] {
        let provider = OidcProvider::new(
            issuer,
            CLIENT_ID,
            discovery_only(ISSUER),
            OidcProviderOptions::new(),
        )
        .unwrap();
        assert_eq!(provider.id(), "oidc");
    }
}

#[test]
fn rejects_an_issuer_that_is_not_a_url() {
    let error = OidcProvider::new(
        "not a url",
        CLIENT_ID,
        discovery_only(ISSUER),
        OidcProviderOptions::new(),
    )
    .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
}

#[test]
fn constructs_a_public_provider_when_no_client_secret_is_given() {
    let provider = OidcProvider::new(
        ISSUER,
        CLIENT_ID,
        discovery_only(ISSUER),
        OidcProviderOptions::new(),
    )
    .unwrap();
    assert_eq!(provider.id(), "oidc");
}

#[test]
fn authenticates_a_secretless_provider_with_a_body_client_id_and_no_authorization() {
    let http = FakeHttp::new(|sent| {
        if sent.url == format!("{ISSUER}/token") {
            return reply_json(
                200,
                &json!({ "access_token": "at", "token_type": "Bearer" }),
            );
        }
        discovery(sent, ISSUER, &json!({})).unwrap_or_else(|| respond(404, None, ""))
    });
    let provider = OidcProvider::new(
        ISSUER,
        CLIENT_ID,
        Arc::clone(&http) as Arc<dyn HttpClient>,
        OidcProviderOptions::new(),
    )
    .unwrap();
    let flow = ExternalAuthFlow::new(Arc::new(provider));
    let started = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
    assert!(
        block_on(flow.finish(
            &format!("code=c&state={}", started.transient.state),
            &started.transient
        ))
        .is_err()
    );
    let token = http
        .sent()
        .into_iter()
        .find(|sent| sent.path() == "/token")
        .unwrap();
    assert_eq!(
        token.header("authorization"),
        None,
        "a secretless provider must not send Basic credentials"
    );
    assert_eq!(token.form("client_id").as_deref(), Some(CLIENT_ID));
}

#[test]
fn rejects_a_discovery_document_whose_issuer_differs_from_the_configured_issuer() {
    let provider = OidcProvider::new(
        "https://real.example",
        CLIENT_ID,
        discovery_only("https://evil.example"),
        OidcProviderOptions::new().with_client_secret(CLIENT_SECRET),
    )
    .unwrap();
    let error = start(provider).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
    assert!(error.message().contains("https://evil.example"));
    assert!(error.message().contains("https://real.example"));
}

#[test]
fn tolerates_a_trailing_slash_difference_between_configured_and_document_issuer() {
    let provider = OidcProvider::new(
        "https://real.example/",
        CLIENT_ID,
        discovery_only("https://real.example"),
        OidcProviderOptions::new().with_client_secret(CLIENT_SECRET),
    )
    .unwrap();
    assert!(
        start(provider)
            .unwrap()
            .contains("https://real.example/authorize")
    );
}

#[test]
fn refuses_discovered_endpoints_that_are_not_https() {
    let http = FakeHttp::new(|sent| {
        if sent.path().ends_with("/.well-known/openid-configuration") {
            return reply_json(
                200,
                &json!({
                    "issuer": ISSUER,
                    "authorization_endpoint": format!("{ISSUER}/authorize"),
                    "token_endpoint": "http://sso.example/token",
                }),
            );
        }
        respond(404, None, "")
    });
    let provider = OidcProvider::new(ISSUER, CLIENT_ID, http, OidcProviderOptions::new()).unwrap();
    let error = start(provider).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
    assert!(
        error.message().contains("must use https"),
        "{}",
        error.message()
    );
}

#[test]
fn refuses_to_follow_a_discovery_redirect() {
    let http = FakeHttp::new(|_| {
        let mut response = respond(302, None, "")?;
        response
            .headers_mut()
            .insert("location", "https://evil.example/".parse().unwrap());
        Ok(response)
    });
    let provider = OidcProvider::new(
        ISSUER,
        CLIENT_ID,
        Arc::clone(&http) as Arc<dyn HttpClient>,
        OidcProviderOptions::new(),
    )
    .unwrap();
    let error = start(provider).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
    assert!(
        http.sent().iter().all(|sent| sent.url.starts_with(ISSUER)),
        "the redirect target must never be contacted"
    );
}

fn counting_discovery(issuer: &'static str) -> Arc<FakeHttp> {
    discovery_only(issuer)
}

#[test]
fn shares_one_discovery_fetch_across_connectors_given_the_same_cache() {
    let http = counting_discovery("https://real.example");
    let cache: Arc<dyn DiscoveryCache> = Arc::new(MemoryDiscoveryCache::new());
    for _ in 0..2 {
        let provider = OidcProvider::new(
            "https://real.example",
            CLIENT_ID,
            Arc::clone(&http) as Arc<dyn HttpClient>,
            OidcProviderOptions::new()
                .with_client_secret(CLIENT_SECRET)
                .with_discovery_cache(Arc::clone(&cache)),
        )
        .unwrap();
        start(provider).unwrap();
    }
    assert_eq!(http.hits("/.well-known/openid-configuration"), 1);
}

#[test]
fn re_discovers_per_connector_without_a_shared_cache() {
    let http = counting_discovery("https://real.example");
    for _ in 0..2 {
        let provider = OidcProvider::new(
            "https://real.example",
            CLIENT_ID,
            Arc::clone(&http) as Arc<dyn HttpClient>,
            OidcProviderOptions::new().with_client_secret(CLIENT_SECRET),
        )
        .unwrap();
        start(provider).unwrap();
    }
    assert_eq!(http.hits("/.well-known/openid-configuration"), 2);
}

#[test]
fn signs_in_and_maps_the_id_token_claims() {
    let profile =
        sign_in(json!({ "email": "a@example.com", "email_verified": true, "name": "Ada" }))
            .unwrap();
    assert_eq!(profile.provider, "oidc");
    assert_eq!(profile.subject, "sso-1");
    assert_eq!(profile.email.as_deref(), Some("a@example.com"));
    assert!(profile.email_verified);
    assert_eq!(profile.name.as_deref(), Some("Ada"));
}

#[test]
fn rejects_an_id_token_whose_azp_names_a_different_client() {
    let error = sign_in(json!({ "azp": "another-client" })).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("azp"));
}

#[test]
fn accepts_a_foreign_azp_when_the_config_opts_out_of_the_check() {
    let profile = sign_in_with(
        &TokenStub::new(json!({ "azp": "another-client" }), json!({})),
        OidcProviderOptions::new().with_azp(AzpPolicy::Ignore),
        &[],
    )
    .unwrap();
    assert_eq!(profile.subject, "sso-1");
}

#[test]
fn rejects_a_mismatched_nonce_and_a_missing_subject() {
    let error = sign_in(json!({ "nonce": "replayed" })).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::NonceMismatch);
    let error = sign_in(json!({ "sub": "" })).unwrap_err();
    assert!(error.message().contains("\"sub\""));
}

mod issuer {
    use super::*;

    fn advertised() -> Value {
        json!({ "authorization_response_iss_parameter_supported": true })
    }

    fn refused(metadata: Value, iss: &[&str]) -> (TokenStub, ExternalAuthError) {
        let stub = TokenStub::new(json!({}), metadata);
        let error = sign_in_with(&stub, OidcProviderOptions::new(), iss).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
        assert_eq!(stub.token_calls(), 0);
        (stub, error)
    }

    #[test]
    fn refuses_an_iss_naming_another_issuer_before_redeeming_the_code() {
        let (_, error) = refused(advertised(), &["https://evil.example"]);
        assert!(error.message().contains("does not match the issuer"));
    }

    #[test]
    fn refuses_a_mismatched_iss_from_an_issuer_that_does_not_advertise_it() {
        refused(json!({}), &["https://evil.example"]);
    }

    #[test]
    fn compares_iss_exactly_refusing_a_trailing_slash_variant() {
        refused(advertised(), &["https://sso.example/"]);
    }

    #[test]
    fn compares_iss_case_sensitively_refusing_a_letter_case_variant() {
        let (_, error) = refused(advertised(), &["https://SSO.example"]);
        assert!(error.message().contains("does not match the issuer"));
    }

    #[test]
    fn refuses_a_missing_iss_when_discovery_advertises_the_parameter() {
        let (_, error) = refused(advertised(), &[]);
        assert!(error.message().contains("missing `iss`"));
    }

    #[test]
    fn refuses_a_repeated_iss() {
        refused(advertised(), &[ISSUER, ISSUER]);
    }

    #[test]
    fn accepts_a_missing_iss_when_discovery_does_not_advertise_the_parameter() {
        let stub = TokenStub::new(json!({}), json!({}));
        let profile = sign_in_with(&stub, OidcProviderOptions::new(), &[]).unwrap();
        assert_eq!(profile.subject, "sso-1");
        assert_eq!(stub.token_calls(), 1);
    }

    #[test]
    fn accepts_an_iss_equal_to_the_discovered_issuer() {
        let stub = TokenStub::new(json!({}), advertised());
        let profile = sign_in_with(&stub, OidcProviderOptions::new(), &[ISSUER]).unwrap();
        assert_eq!(profile.subject, "sso-1");
        assert_eq!(stub.token_calls(), 1);
    }
}

#[test]
fn checks_at_hash_against_the_access_token_when_present() {
    let hash = crate::external::id_token_keys::access_token_hash("sso-access-token");
    sign_in(json!({ "at_hash": hash })).unwrap();
    let error = sign_in(json!({ "at_hash": "AAAAAAAAAAAAAAAAAAAAAA" })).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("at_hash"));
}

#[test]
fn applies_a_configured_clock_tolerance() {
    let expired = json!({ "exp": now_seconds() - 5 });
    sign_in(expired.clone()).unwrap();
    let error = sign_in_with(
        &TokenStub::new(expired, json!({})),
        OidcProviderOptions::new().with_clock_tolerance(Duration::ZERO),
        &[],
    )
    .unwrap_err();
    assert!(error.message().contains("expired"));
}

#[test]
fn refuses_discovery_without_a_jwks_uri() {
    let error = sign_in_with(
        &TokenStub::new(json!({}), json!({ "jwks_uri": null })),
        OidcProviderOptions::new(),
        &[],
    )
    .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
    assert!(error.message().contains("jwks_uri"));
}

mod google {
    use super::*;

    const CLIENT_ID: &str = "google-client-id";
    const CLIENT_SECRET: &str = "google-client-secret";
    const REDIRECT_URI: &str = "https://app.example/auth/social/google/callback";
    const USERINFO: &str = "https://openidconnect.googleapis.com/v1/userinfo";

    struct GoogleStub {
        http: Arc<FakeHttp>,
        nonce: Arc<Mutex<Option<String>>>,
    }

    fn google_stub(claims: Value, userinfo: Option<Value>, advertises_iss: bool) -> GoogleStub {
        let nonce: Arc<Mutex<Option<String>>> = Arc::default();
        let seen = Arc::clone(&nonce);
        let http = FakeHttp::new(move |sent| match sent.url.as_str() {
            "https://accounts.google.com/.well-known/oauth-authorization-server" => {
                respond(404, None, "Not Found")
            }
            "https://accounts.google.com/.well-known/openid-configuration" => {
                let mut metadata = json!({
                    "issuer": "https://accounts.google.com",
                    "authorization_endpoint": "https://accounts.google.com/o/oauth2/v2/auth",
                    "token_endpoint": "https://oauth2.googleapis.com/token",
                    "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs",
                });
                if advertises_iss {
                    metadata["authorization_response_iss_parameter_supported"] = json!(true);
                }
                if userinfo.is_some() {
                    metadata["userinfo_endpoint"] = json!(USERINFO);
                }
                reply_json(200, &metadata)
            }
            "https://oauth2.googleapis.com/token" => {
                let mut payload = json!({
                    "iss": "https://accounts.google.com",
                    "aud": CLIENT_ID,
                    "exp": now_seconds() + 3600,
                    "iat": now_seconds(),
                    "nonce": *seen.lock().unwrap(),
                });
                for (name, value) in claims.as_object().unwrap() {
                    payload[name] = value.clone();
                }
                reply_json(
                    200,
                    &json!({
                        "token_type": "Bearer",
                        "access_token": "google-access-token",
                        "expires_in": 3600,
                        "id_token": signed_id_token(&payload),
                    }),
                )
            }
            "https://www.googleapis.com/oauth2/v3/certs" => reply_json(200, &test_jwks()),
            USERINFO => reply_json(200, userinfo.as_ref().unwrap()),
            other => panic!("unexpected request: {} {other}", sent.method),
        });
        GoogleStub { http, nonce }
    }

    fn sign_in(
        stub: &GoogleStub,
        options: OidcProviderOptions,
        iss: Option<&str>,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        let provider = google_provider(
            CLIENT_ID,
            CLIENT_SECRET,
            Arc::clone(&stub.http) as Arc<dyn HttpClient>,
            options,
        )
        .unwrap();
        let flow = ExternalAuthFlow::new(Arc::new(provider));
        let started = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
        assert!(
            started
                .url
                .contains("https://accounts.google.com/o/oauth2/v2/auth")
        );
        *stub.nonce.lock().unwrap() = started.transient.nonce.clone();
        let mut callback = format!("code=google-code&state={}", started.transient.state);
        if let Some(iss) = iss {
            callback.push_str("&iss=");
            callback.extend(url::form_urlencoded::byte_serialize(iss.as_bytes()));
        }
        block_on(flow.finish(&callback, &started.transient))
    }

    fn default_sign_in(stub: &GoogleStub) -> Result<ExternalProfile, ExternalAuthError> {
        sign_in(stub, OidcProviderOptions::new(), None)
    }

    #[test]
    fn maps_google_claims_and_keeps_hd_in_raw_when_email_verified_is_true() {
        let stub = google_stub(
            json!({
                "sub": "g-123",
                "email": "ada@example.com",
                "email_verified": true,
                "name": "Ada Lovelace",
                "given_name": "Ada",
                "family_name": "Lovelace",
                "picture": "https://img.example/ada.png",
                "hd": "example.com",
            }),
            None,
            false,
        );
        let profile = default_sign_in(&stub).unwrap();
        assert_eq!(profile.provider, "google");
        assert_eq!(profile.subject, "g-123");
        assert_eq!(profile.email.as_deref(), Some("ada@example.com"));
        assert!(profile.email_verified);
        assert_eq!(profile.name.as_deref(), Some("Ada Lovelace"));
        assert_eq!(profile.given_name.as_deref(), Some("Ada"));
        assert_eq!(profile.family_name.as_deref(), Some("Lovelace"));
        assert_eq!(
            profile.picture.as_deref(),
            Some("https://img.example/ada.png")
        );
        assert_eq!(profile.raw["hd"], "example.com");
        let token = stub
            .http
            .sent()
            .into_iter()
            .find(|sent| sent.url == "https://oauth2.googleapis.com/token")
            .unwrap();
        assert!(token.header("authorization").unwrap().starts_with("Basic "));
        assert_eq!(token.form("code").as_deref(), Some("google-code"));
        assert_eq!(token.form("redirect_uri").as_deref(), Some(REDIRECT_URI));
        assert!(token.form("code_verifier").is_some());
    }

    #[test]
    fn maps_email_verified_false_to_email_verified_false() {
        let stub = google_stub(
            json!({ "sub": "g-456", "email": "grace@example.com", "email_verified": false }),
            None,
            false,
        );
        let profile = default_sign_in(&stub).unwrap();
        assert_eq!(profile.email.as_deref(), Some("grace@example.com"));
        assert!(!profile.email_verified);
    }

    #[test]
    fn defaults_email_verified_to_false_when_the_claim_is_absent() {
        let stub = google_stub(
            json!({ "sub": "g-789", "email": "joan@example.com" }),
            None,
            false,
        );
        assert!(!default_sign_in(&stub).unwrap().email_verified);
    }

    #[test]
    fn rejects_an_expired_id_token() {
        let stub = google_stub(
            json!({ "sub": "g-exp", "email": "old@example.com", "exp": now_seconds() - 3600 }),
            None,
            false,
        );
        let error = default_sign_in(&stub).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("expired"));
    }

    #[test]
    fn rejects_an_id_token_with_multiple_audiences_and_a_foreign_azp() {
        let stub = google_stub(
            json!({
                "sub": "g-azp",
                "email": "azp@example.com",
                "aud": [CLIENT_ID, "another-client"],
                "azp": "another-client",
            }),
            None,
            false,
        );
        let error = default_sign_in(&stub).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("azp"));
    }

    #[test]
    fn accepts_a_cross_client_azp_when_the_config_opts_out_of_the_check() {
        let stub = google_stub(
            json!({
                "sub": "g-cross-client",
                "email": "cross@example.com",
                "azp": "another-client-of-the-same-project",
            }),
            None,
            false,
        );
        let profile = sign_in(
            &stub,
            OidcProviderOptions::new().with_azp(AzpPolicy::Ignore),
            None,
        )
        .unwrap();
        assert_eq!(profile.subject, "g-cross-client");
    }

    #[test]
    fn accepts_a_single_element_aud_array_with_no_azp_claim() {
        let stub = google_stub(
            json!({
                "sub": "g-single-aud",
                "email": "single@example.com",
                "email_verified": true,
                "aud": [CLIENT_ID],
            }),
            None,
            false,
        );
        let profile = default_sign_in(&stub).unwrap();
        assert_eq!(profile.subject, "g-single-aud");
        assert_eq!(profile.email.as_deref(), Some("single@example.com"));
    }

    #[test]
    fn merges_userinfo_claims_over_id_token_claims_when_the_sub_matches() {
        let stub = google_stub(
            json!({
                "sub": "g-123",
                "email": "ada@example.com",
                "email_verified": true,
                "picture": "https://img.example/stale.png",
            }),
            Some(json!({
                "sub": "g-123",
                "picture": "https://img.example/fresh.png",
                "locale": "en-GB",
            })),
            false,
        );
        let profile = default_sign_in(&stub).unwrap();
        assert_eq!(
            profile.picture.as_deref(),
            Some("https://img.example/fresh.png")
        );
        assert_eq!(profile.raw["locale"], "en-GB");
        assert_eq!(profile.email.as_deref(), Some("ada@example.com"));
    }

    #[test]
    fn refuses_a_userinfo_response_whose_sub_does_not_match_the_id_token() {
        let stub = google_stub(
            json!({ "sub": "g-123", "email": "ada@example.com", "email_verified": true }),
            Some(json!({ "sub": "g-999", "email": "attacker@example.com" })),
            false,
        );
        let error = default_sign_in(&stub).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("\"sub\""));
    }

    #[test]
    fn takes_email_and_email_verified_from_userinfo_as_a_pair() {
        let stub = google_stub(
            json!({ "sub": "g-123", "email": "ada@example.com", "email_verified": true }),
            Some(json!({ "sub": "g-123", "email": "other@example.com" })),
            false,
        );
        let profile = default_sign_in(&stub).unwrap();
        assert_eq!(profile.email.as_deref(), Some("other@example.com"));
        assert!(!profile.email_verified);
    }

    #[test]
    fn keeps_the_id_token_pair_and_protocol_claims_when_userinfo_lacks_an_email() {
        let stub = google_stub(
            json!({ "sub": "g-123", "email": "ada@example.com", "email_verified": true }),
            Some(json!({
                "sub": "g-123",
                "email_verified": false,
                "iss": "https://evil.example",
                "name": "Ada",
            })),
            false,
        );
        let profile = default_sign_in(&stub).unwrap();
        assert_eq!(profile.email.as_deref(), Some("ada@example.com"));
        assert!(profile.email_verified);
        assert_eq!(profile.name.as_deref(), Some("Ada"));
        assert_eq!(profile.raw["iss"], json!("https://accounts.google.com"));
    }

    #[test]
    fn refuses_a_callback_iss_naming_another_issuer_before_redeeming_the_code() {
        let stub = google_stub(json!({ "sub": "g-mixup" }), None, false);
        let error = sign_in(
            &stub,
            OidcProviderOptions::new(),
            Some("https://evil.example"),
        )
        .unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
        assert!(error.message().contains("[google]"));
        assert_eq!(stub.http.hits("/token"), 0);
    }

    #[test]
    fn refuses_a_missing_callback_iss_once_googles_discovery_advertises_it() {
        let stub = google_stub(json!({ "sub": "g-no-iss" }), None, true);
        let error = default_sign_in(&stub).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
        assert_eq!(stub.http.hits("/token"), 0);
    }

    #[test]
    fn accepts_a_callback_iss_of_accounts_google_com() {
        let stub = google_stub(json!({ "sub": "g-iss" }), None, true);
        let profile = sign_in(
            &stub,
            OidcProviderOptions::new(),
            Some("https://accounts.google.com"),
        )
        .unwrap();
        assert_eq!(profile.subject, "g-iss");
    }
}

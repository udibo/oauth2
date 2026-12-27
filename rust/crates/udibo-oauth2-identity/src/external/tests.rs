//! The response cap and deadline every connector read shares: the port of
//! `response-limit.test.ts` and `read-deadline.test.ts`. The `HttpClient`
//! enforces both (`HttpError::ResponseTooLarge` and `HttpError::Timeout`), so
//! these cases check that each read asks for the connector limits and maps
//! the client's refusal.

use std::sync::Arc;

use futures_executor::block_on;
use serde_json::{Map, Value, json};
use udibo_oauth2::transport::{HttpClient, HttpError};

use super::test_support::{
    FakeHttp, Sent, json as reply_json, now_seconds, respond, segment, sign_test_id_token,
    test_jwks,
};
use super::*;

const LIMIT: usize = MAX_PROVIDER_RESPONSE_BYTES;
const REDIRECT_URI: &str = "https://app.example/cb";

/// A JSON object of exactly `size` bytes holding `fields` and padding.
fn json_of_size(size: usize, fields: Value) -> String {
    let mut object = fields;
    object["pad"] = json!("");
    let base = object.to_string().len();
    object["pad"] = json!("p".repeat(size - base));
    let body = object.to_string();
    assert_eq!(body.len(), size);
    body
}

#[test]
fn debug_omits_external_provider_credentials() {
    let profile = ExternalProfileInput {
        code: "presented-code",
        code_verifier: Some("presented-verifier"),
        ..input()
    };
    let request = ExternalAuthorizationUrlInput {
        redirect_uri: REDIRECT_URI,
        state: "presented-state",
        code_verifier: profile.code_verifier,
        nonce: Some("presented-nonce"),
        scopes: &[],
        prompt: None,
    };
    assert!(!format!("{profile:?} {request:?}").contains("presented-"));
}

fn input() -> ExternalProfileInput<'static> {
    ExternalProfileInput {
        code: "code",
        redirect_uri: REDIRECT_URI,
        code_verifier: None,
        nonce: None,
        iss: None,
    }
}

type Reply = Result<http::Response<bytes::Bytes>, HttpError>;

fn generic(
    user_info: impl Fn() -> Reply + Send + Sync + 'static,
) -> (Arc<FakeHttp>, OAuth2Provider) {
    let http = FakeHttp::new(move |sent: &Sent| match sent.path().as_str() {
        "/token" => reply_json(
            200,
            &json!({ "access_token": "at", "token_type": "Bearer" }),
        ),
        "/userinfo" => user_info(),
        _ => respond(404, None, ""),
    });
    let provider = OAuth2Provider::new(
        "acme",
        "Acme",
        OAuth2Endpoints::new(
            "https://acme.example/authorize",
            "https://acme.example/token",
        )
        .with_user_info("https://acme.example/userinfo"),
        "client",
        "secret",
        Arc::new(
            |profile: &Map<String, Value>, _: &OAuth2TokenResult| OAuth2ProfileMapping {
                subject: profile
                    .get("id")
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                ..OAuth2ProfileMapping::default()
            },
        ),
        Arc::clone(&http) as Arc<dyn HttpClient>,
    )
    .with_scopes(["identify"]);
    (http, provider)
}

fn assert_connector_limits(http: &FakeHttp) {
    let sent = http.sent();
    assert!(!sent.is_empty());
    for sent in sent {
        assert_eq!(
            sent.limits.timeout, PROVIDER_REQUEST_TIMEOUT,
            "{}",
            sent.url
        );
        let expected = if sent.url.ends_with("/jwks") || sent.url.ends_with("/auth/keys") {
            udibo_oauth2::client::MAX_JWKS_BYTES
        } else {
            LIMIT
        };
        assert_eq!(sent.limits.max_response_bytes, expected, "{}", sent.url);
    }
}

fn oidc(user_info: impl Fn() -> Reply + Send + Sync + 'static) -> (Arc<FakeHttp>, OidcProvider) {
    let issuer = "https://sso.example";
    let id_token = sign_test_id_token(&json!({
        "iss": issuer,
        "aud": "client",
        "sub": "sso-1",
        "email": "id-token@example.com",
        "exp": now_seconds() + 3600,
        "iat": now_seconds(),
    }));
    let http = FakeHttp::new(move |sent: &Sent| match sent.path().as_str() {
        "/.well-known/openid-configuration" => reply_json(
            200,
            &json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/authorize"),
                "token_endpoint": format!("{issuer}/token"),
                "userinfo_endpoint": format!("{issuer}/userinfo"),
                "jwks_uri": format!("{issuer}/jwks"),
            }),
        ),
        "/jwks" => reply_json(200, &test_jwks()),
        "/token" => reply_json(
            200,
            &json!({ "access_token": "at", "token_type": "Bearer", "id_token": id_token }),
        ),
        "/userinfo" => user_info(),
        _ => respond(404, None, ""),
    });
    let provider = OidcProvider::new(
        issuer,
        "client",
        Arc::clone(&http) as Arc<dyn HttpClient>,
        OidcProviderOptions::new().with_client_secret("secret"),
    )
    .unwrap();
    (http, provider)
}

mod response_limit {
    use super::*;

    #[test]
    fn reads_a_profile_response_of_exactly_64_kib() {
        let (http, provider) = generic(|| {
            respond(
                200,
                Some("application/json"),
                json_of_size(LIMIT, json!({ "id": 7 })),
            )
        });
        let profile = block_on(provider.fetch_profile(input())).unwrap();
        assert_eq!(profile.subject, "7");
        assert_connector_limits(&http);
    }

    #[test]
    fn refuses_a_profile_response_one_byte_over_64_kib() {
        let (_, provider) = generic(|| {
            respond(
                200,
                Some("application/json"),
                json_of_size(LIMIT + 1, json!({ "id": 7 })),
            )
        });
        let error = block_on(provider.fetch_profile(input())).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(
            error.message().contains(&format!(
                "Acme profile endpoint response exceeded {LIMIT} bytes"
            )),
            "{}",
            error.message()
        );
    }

    #[test]
    fn refuses_a_github_user_response_over_64_kib() {
        let http = FakeHttp::new(|sent: &Sent| match sent.path().as_str() {
            "/login/oauth/access_token" => reply_json(
                200,
                &json!({ "access_token": "at", "token_type": "bearer" }),
            ),
            "/user" => respond(
                200,
                Some("application/json"),
                json_of_size(LIMIT + 1, json!({ "id": 7 })),
            ),
            "/user/emails" => respond(200, Some("application/json"), "[]"),
            _ => respond(404, None, ""),
        });
        let provider =
            GithubProvider::new("client", "secret", Arc::clone(&http) as Arc<dyn HttpClient>);
        let error = block_on(provider.fetch_profile(input())).unwrap_err();
        assert!(
            error.message().contains(&format!(
                "https://api.github.com/user response exceeded {LIMIT} bytes"
            )),
            "{}",
            error.message()
        );
        assert_connector_limits(&http);
    }

    #[test]
    fn discards_an_oidc_userinfo_response_over_64_kib_and_keeps_the_id_token_claims() {
        let (http, provider) = oidc(|| {
            respond(
                200,
                Some("application/json"),
                json_of_size(
                    LIMIT + 1,
                    json!({ "sub": "sso-1", "email": "userinfo@example.com" }),
                ),
            )
        });
        let profile = block_on(provider.fetch_profile(input())).unwrap();
        assert_eq!(profile.email.as_deref(), Some("id-token@example.com"));
        assert_eq!(http.hits("/userinfo"), 1);
        assert_connector_limits(&http);
    }

    #[test]
    fn refuses_an_apple_jwks_over_256_kib() {
        let http = FakeHttp::new(|sent: &Sent| match sent.path().as_str() {
            "/auth/token" => reply_json(
                200,
                &json!({
                    "id_token": format!(
                        "{}.{}.sig",
                        segment(&json!({ "alg": "RS256", "kid": "k" })),
                        segment(&json!({}))
                    ),
                }),
            ),
            "/auth/keys" => respond(
                200,
                Some("application/json"),
                json_of_size(
                    udibo_oauth2::client::MAX_JWKS_BYTES + 1,
                    json!({ "keys": [] }),
                ),
            ),
            _ => respond(404, None, ""),
        });
        struct Stub;
        #[async_trait::async_trait]
        impl AppleClientSecretSource for Stub {
            async fn client_secret(&self) -> Result<String, ExternalAuthError> {
                Ok("stub".to_owned())
            }
        }
        let provider = AppleProvider::with_client_secret(
            "com.example.web",
            Arc::new(Stub),
            Arc::clone(&http) as Arc<dyn HttpClient>,
        );
        let error = block_on(provider.fetch_profile(input())).unwrap_err();
        assert!(
            error.message().contains(&format!(
                "Apple's JWKS endpoint response exceeded {} bytes",
                udibo_oauth2::client::MAX_JWKS_BYTES
            )),
            "{}",
            error.message()
        );
        assert_connector_limits(&http);
    }
}

mod read_deadline {
    use super::*;

    #[test]
    fn is_refused_at_the_deadline_by_the_generic_profile_read() {
        let (_, provider) = generic(|| Err(HttpError::Timeout));
        let error = block_on(provider.fetch_profile(input())).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(
            error.message().contains("Acme profile endpoint"),
            "{}",
            error.message()
        );
        assert!(error.message().contains("timed out"));
    }

    #[test]
    fn is_refused_at_the_deadline_by_each_github_read() {
        for stalled in ["/user", "/user/emails"] {
            let http = FakeHttp::new(move |sent: &Sent| {
                let path = sent.path();
                if path == stalled {
                    return Err(HttpError::Timeout);
                }
                match path.as_str() {
                    "/login/oauth/access_token" => reply_json(
                        200,
                        &json!({ "access_token": "at", "token_type": "bearer" }),
                    ),
                    "/user" => reply_json(200, &json!({ "id": 7 })),
                    _ => reply_json(200, &json!([])),
                }
            });
            let provider = GithubProvider::new("client", "secret", http);
            let error = block_on(provider.fetch_profile(input())).unwrap_err();
            assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
            assert!(
                error.message().contains("timed out"),
                "{stalled}: {}",
                error.message()
            );
        }
    }

    #[test]
    fn gives_up_on_oidc_userinfo_at_the_deadline_and_keeps_the_id_token_claims() {
        let (_, provider) = oidc(|| Err(HttpError::Timeout));
        let profile = block_on(provider.fetch_profile(input())).unwrap();
        assert_eq!(profile.subject, "sso-1");
        assert_eq!(profile.email.as_deref(), Some("id-token@example.com"));
    }
}

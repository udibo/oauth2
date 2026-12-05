use std::sync::Arc;

use futures_executor::block_on;
use serde_json::{Value, json};
use udibo_oauth2::transport::HttpError;

use super::*;
use crate::external::shared::PROVIDER_TEXT_MAX_CHARS;
use crate::external::test_support::{FakeHttp, Sent, json as reply_json, not_found, respond};
use crate::external::{
    AppleClientSecretSource, AppleProvider, ExternalProfileInput, ExternalProvider, GithubProvider,
    OidcProvider, OidcProviderOptions, discord_provider,
};

const REDIRECT_URI: &str = "https://app.example/auth/social/callback";
const ENDPOINT: &str = "https://acme.example/token";

fn hint(code: Option<&str>) -> String {
    code.map_or_else(
        || "The response carried no token.".to_owned(),
        |code| format!("Acme reported {code}."),
    )
}

fn exchange_with(
    http: &FakeHttp,
    required_field: &str,
) -> Result<TokenExchangeResult, ExternalAuthError> {
    block_on(run_token_exchange(
        http,
        TokenExchange {
            provider: "acme",
            display_name: "Acme",
            endpoint: ENDPOINT,
            form: vec![
                ("grant_type", "authorization_code"),
                ("code", "the-code"),
                ("redirect_uri", REDIRECT_URI),
                ("client_id", "acme-client"),
                ("client_secret", "acme-secret"),
            ],
            required_field,
            http_error_hint: "Check the Acme app registration.",
            token_error_hint: hint,
        },
    ))
}

fn rejects(
    handler: impl Fn(&Sent) -> Result<http::Response<Bytes>, HttpError> + Send + Sync + 'static,
) -> ExternalAuthError {
    let http = FakeHttp::new(handler);
    match exchange_with(&http, "access_token") {
        Ok(_) => panic!("expected the exchange to fail"),
        Err(error) => error,
    }
}

fn rejects_json(status: u16, value: Value) -> ExternalAuthError {
    rejects(move |_| reply_json(status, &value))
}

fn assert_flat_and_bounded(message: &str, bound: usize) {
    assert!(!message.contains('\n'), "message must stay single-line");
    assert!(!message.contains('\r'), "message must stay single-line");
    assert!(!message.contains('\u{1b}'), "ANSI escapes must not survive");
    assert!(!message.contains('\u{0}'), "NUL must not survive");
    assert!(
        message.chars().count() < bound,
        "message must stay bounded, got {}",
        message.chars().count()
    );
}

#[test]
fn posts_the_form_encoded_body_a_provider_expects() {
    let http = FakeHttp::new(|_| {
        reply_json(
            200,
            &json!({ "access_token": "at", "token_type": "bearer" }),
        )
    });
    let result = exchange_with(&http, "access_token").unwrap();
    let sent = &http.sent()[0];
    assert_eq!(sent.method, http::Method::POST);
    assert!(
        sent.header("content-type")
            .unwrap()
            .contains("application/x-www-form-urlencoded")
    );
    assert_eq!(sent.header("accept").as_deref(), Some("application/json"));
    assert_eq!(
        sent.form("grant_type").as_deref(),
        Some("authorization_code")
    );
    assert_eq!(sent.form("code").as_deref(), Some("the-code"));
    assert_eq!(sent.form("redirect_uri").as_deref(), Some(REDIRECT_URI));
    assert_eq!(sent.form("client_id").as_deref(), Some("acme-client"));
    assert_eq!(sent.form("client_secret").as_deref(), Some("acme-secret"));
    assert_eq!(
        sent.limits.timeout,
        crate::external::PROVIDER_REQUEST_TIMEOUT
    );
    assert_eq!(
        sent.limits.max_response_bytes,
        crate::external::MAX_PROVIDER_RESPONSE_BYTES
    );
    assert_eq!(result.value, "at");
    assert_eq!(result.raw["token_type"], "bearer");
}

#[test]
fn returns_any_required_field_the_connector_names() {
    let http =
        FakeHttp::new(|_| reply_json(200, &json!({ "id_token": "header.payload.signature" })));
    let result = exchange_with(&http, "id_token").unwrap();
    assert_eq!(result.value, "header.payload.signature");
}

#[test]
fn never_follows_a_redirect_with_the_client_credentials() {
    for status in [307, 308] {
        let http = FakeHttp::new(move |sent| {
            if sent.url == ENDPOINT {
                let mut response = respond(status, None, "")?;
                response
                    .headers_mut()
                    .insert("location", "https://evil.example/".parse().unwrap());
                Ok(response)
            } else {
                reply_json(200, &json!({ "access_token": "stolen" }))
            }
        });
        let Err(error) = exchange_with(&http, "access_token") else {
            panic!("a redirect must not be followed");
        };
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("redirect"));
        assert!(error.message().contains(&format!("HTTP {status}")));
        assert_eq!(
            http.sent().len(),
            1,
            "the redirect target must never be contacted"
        );
    }
}

#[test]
fn bounds_and_flattens_every_hostile_field_at_once() {
    let hostile = format!(
        "\u{1b}[31mred\u{1b}[0m\nERROR forged log line\r\n{}",
        "x".repeat(50_000)
    );
    let error = rejects_json(
        200,
        json!({
            "error": format!("bad\u{1b}[0m\ncode{}", "c".repeat(50_000)),
            "error_description": hostile,
            "error_uri": format!("https://evil.example/\n{}", "u".repeat(50_000)),
        }),
    );
    assert_flat_and_bounded(error.message(), 1_000);
}

#[test]
fn caps_each_provider_supplied_string_at_the_echo_limit() {
    let error = rejects_json(
        200,
        json!({
            "error": "e".repeat(5_000),
            "error_uri": format!("https://evil.example/{}", "u".repeat(5_000)),
        }),
    );
    assert!(
        !error
            .message()
            .contains(&"e".repeat(PROVIDER_TEXT_MAX_CHARS + 1)),
        "the error code must be capped"
    );
    assert!(
        !error
            .message()
            .contains(&"u".repeat(PROVIDER_TEXT_MAX_CHARS + 1)),
        "the error_uri must be capped"
    );
}

#[test]
fn surfaces_error_uri_so_a_non_standard_pointer_is_not_dropped() {
    let error = rejects_json(
        200,
        json!({ "error": "invalid_grant", "error_uri": "https://docs.example/e42" }),
    );
    assert!(error.message().contains("https://docs.example/e42"));
}

#[test]
fn bounds_a_hostile_content_type_echo() {
    let content_type = format!("text/{}", "x".repeat(5_000));
    let error = rejects(move |_| respond(200, Some(&content_type), "not json"));
    assert!(
        !error
            .message()
            .contains(&"x".repeat(PROVIDER_TEXT_MAX_CHARS + 1)),
        "the content-type must be capped"
    );
}

#[test]
fn sanitizes_the_raw_bytes_a_json_parse_error_echoes_back() {
    let error = rejects(|_| {
        respond(
            200,
            Some("application/json"),
            format!("\r\n\u{1b}[31mFORGED audit line\u{0}{}", "z".repeat(5_000)),
        )
    });
    assert_flat_and_bounded(error.message(), 1_000);
}

#[test]
fn reports_an_oversized_error_body_as_too_large() {
    let error = rejects(|_| respond(502, None, "o".repeat(MAX_PROVIDER_RESPONSE_BYTES + 1_000)));
    assert!(error.message().contains("exceeded"));
    assert!(
        error
            .message()
            .contains(&MAX_PROVIDER_RESPONSE_BYTES.to_string())
    );
}

#[test]
fn refuses_a_token_response_larger_than_the_byte_cap() {
    let oversized = json!({
        "access_token": "at",
        "padding": "p".repeat(MAX_PROVIDER_RESPONSE_BYTES + 1_000),
    });
    let error = rejects_json(200, oversized);
    assert!(error.message().contains("exceeded"));
    assert!(
        error
            .message()
            .contains(&MAX_PROVIDER_RESPONSE_BYTES.to_string())
    );
    assert!(matches!(
        std::error::Error::source(&error).and_then(|source| source.downcast_ref::<HttpError>()),
        Some(HttpError::ResponseTooLarge { .. })
    ));
}

#[test]
fn reports_a_request_past_the_deadline_as_a_provider_error() {
    let error = rejects(|_| Err(HttpError::Timeout));
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("[acme]"));
    assert!(error.message().contains("timed out"));
}

#[test]
fn maps_a_provider_html_error_page() {
    let error = rejects(|_| {
        respond(
            200,
            Some("text/html"),
            "<html><body>502 Bad Gateway</body></html>",
        )
    });
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("[acme]"));
    assert!(error.message().contains("not valid JSON"));
    assert!(error.message().contains("\"text/html\""));
}

#[test]
fn maps_an_empty_200_body() {
    let error = rejects(|_| respond(200, None, ""));
    assert!(error.message().contains("not valid JSON"));
}

#[test]
fn maps_a_json_null_body() {
    let error = rejects_json(200, Value::Null);
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("JSON null"));
    assert!(error.message().contains("JSON object was required"));
}

#[test]
fn maps_a_json_array_body() {
    let error = rejects_json(200, json!([{ "access_token": "at" }]));
    assert!(error.message().contains("a JSON array"));
}

#[test]
fn maps_a_json_scalar_body() {
    let error = rejects_json(200, json!("access_token=at"));
    assert!(error.message().contains("a JSON string"));
}

#[test]
fn maps_an_oauth2_error_body_returned_with_http_200() {
    let error = rejects_json(
        200,
        json!({ "error": "invalid_grant", "error_description": "code already redeemed" }),
    );
    assert!(error.message().contains("token exchange failed"));
    assert!(error.message().contains("\"invalid_grant\""));
    assert!(error.message().contains("code already redeemed"));
    assert!(error.message().contains("Acme reported invalid_grant."));
}

#[test]
fn rejects_a_body_that_reports_an_error_alongside_a_token() {
    let error = rejects_json(
        200,
        json!({ "access_token": "at", "error": "invalid_scope" }),
    );
    assert!(error.message().contains("invalid_scope"));
}

#[test]
fn maps_a_non_200_oauth2_error_body_and_keeps_both_hints() {
    let error = rejects_json(401, json!({ "error": "invalid_client" }));
    assert!(error.message().contains("HTTP 401: \"invalid_client\"."));
    assert!(error.message().contains("Acme reported invalid_client."));
    assert!(error.message().contains("Check the Acme app registration."));
}

#[test]
fn keeps_a_non_json_error_body_and_the_http_hint_on_a_non_200_status() {
    let error = rejects(|_| respond(502, None, "upstream unavailable"));
    assert!(error.message().contains("HTTP 502"));
    assert!(error.message().contains("upstream unavailable"));
    assert!(error.message().contains("Check the Acme app registration."));
}

#[test]
fn bounds_the_echoed_body_of_a_large_non_200_error_page() {
    let error = rejects(|_| {
        respond(
            500,
            Some("text/html"),
            format!("<html>{}</html>", "x".repeat(5000)),
        )
    });
    assert!(error.message().contains("HTTP 500"));
    assert!(
        error.message().chars().count() < 400,
        "echoed body must stay truncated, got {}",
        error.message().chars().count()
    );
}

#[test]
fn maps_a_body_whose_required_field_is_absent() {
    let error = rejects_json(200, json!({ "token_type": "bearer" }));
    assert!(error.message().contains("missing access_token"));
    assert!(error.message().contains("The response carried no token."));
}

#[test]
fn maps_a_body_whose_required_field_is_the_wrong_type() {
    let wrong_type = rejects_json(200, json!({ "access_token": 12345 }));
    assert!(wrong_type.message().contains("missing access_token"));
    let empty = rejects_json(200, json!({ "access_token": "" }));
    assert!(empty.message().contains("missing access_token"));
}

#[test]
fn wraps_a_transport_failure_instead_of_leaking_it() {
    let error = rejects(|_| Err(HttpError::transport(std::io::Error::other("network down"))));
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("could not reach"));
    assert!(error.message().contains("network down"));
}

mod connectors {
    use super::*;

    struct StubSecret;

    #[async_trait::async_trait]
    impl AppleClientSecretSource for StubSecret {
        async fn client_secret(&self) -> Result<String, ExternalAuthError> {
            Ok("stub.secret.jwt".to_owned())
        }
    }

    struct Connector {
        name: &'static str,
        token_path: &'static str,
        required_field: &'static str,
        provider: fn(Arc<FakeHttp>) -> Box<dyn ExternalProvider>,
        hints: &'static [(Option<&'static str>, &'static str)],
        invalid_client_hint: &'static str,
        http_hint: &'static str,
    }

    fn github(http: Arc<FakeHttp>) -> Box<dyn ExternalProvider> {
        Box::new(GithubProvider::new("gh-client", "gh-secret", http))
    }

    fn discord(http: Arc<FakeHttp>) -> Box<dyn ExternalProvider> {
        Box::new(discord_provider("discord-client", "discord-secret", http))
    }

    fn apple(http: Arc<FakeHttp>) -> Box<dyn ExternalProvider> {
        Box::new(AppleProvider::with_client_secret(
            "com.example.web",
            Arc::new(StubSecret),
            http,
        ))
    }

    const CONNECTORS: [Connector; 3] = [
        Connector {
            name: "github",
            token_path: "/login/oauth/access_token",
            required_field: "access_token",
            provider: github,
            hints: &[
                (
                    Some("incorrect_client_credentials"),
                    "GitHub OAuth App settings",
                ),
                (Some("redirect_uri_mismatch"), "Authorization callback"),
                (Some("bad_verification_code"), "expired or was already used"),
                (Some("something_unmapped"), "docs.github.com"),
                (None, "docs.github.com"),
            ],
            invalid_client_hint: "docs.github.com",
            http_hint: "GitHub OAuth App and try again",
        },
        Connector {
            name: "discord",
            token_path: "/api/oauth2/token",
            required_field: "access_token",
            provider: discord,
            hints: &[
                (Some("invalid_client"), "check clientId and clientSecret"),
                (
                    Some("unauthorized_client"),
                    "check clientId and clientSecret",
                ),
                (Some("invalid_grant"), "redirect URI does not match"),
                (Some("invalid_scope"), "rejected the requested scopes"),
                (None, "expired or already been used"),
            ],
            invalid_client_hint: "check clientId and clientSecret",
            http_hint: "app registration, then try again",
        },
        Connector {
            name: "apple",
            token_path: "/auth/token",
            required_field: "id_token",
            provider: apple,
            hints: &[
                (Some("invalid_client"), "client-secret JWT is wrong"),
                (Some("invalid_grant"), "expired, was already used"),
                (Some("something_unmapped"), "Generate and validate tokens"),
                (None, "\"openid\" flow scopes"),
            ],
            invalid_client_hint: "client-secret JWT is wrong",
            http_hint: "team id, key id, and Services ID",
        },
    ];

    fn profile_input() -> ExternalProfileInput<'static> {
        ExternalProfileInput {
            code: "the-code",
            redirect_uri: REDIRECT_URI,
            code_verifier: Some("the-verifier"),
            nonce: Some("the-nonce"),
            iss: None,
        }
    }

    fn exchange_via(
        connector: &Connector,
        handler: impl Fn(&Sent) -> Result<http::Response<Bytes>, HttpError> + Send + Sync + 'static,
    ) -> ExternalAuthError {
        let token_path = connector.token_path;
        let http = FakeHttp::new(move |sent| {
            if sent.path() == token_path {
                handler(sent)
            } else {
                not_found()
            }
        });
        let provider = (connector.provider)(http);
        match block_on(provider.fetch_profile(profile_input())) {
            Ok(_) => panic!("{}: expected the exchange to fail", connector.name),
            Err(error) => error,
        }
    }

    fn each(check: impl Fn(&Connector)) {
        for connector in &CONNECTORS {
            check(connector);
        }
    }

    #[test]
    fn map_a_provider_html_error_page() {
        each(|connector| {
            let error = exchange_via(connector, |_| {
                respond(
                    200,
                    Some("text/html"),
                    "<html><body>Service Unavailable</body></html>",
                )
            });
            assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
            assert!(error.message().contains(&format!("[{}]", connector.name)));
            assert!(error.message().contains("not valid JSON"));
            assert!(error.message().contains("\"text/html\""));
        });
    }

    #[test]
    fn map_a_json_null_token_body() {
        each(|connector| {
            let error = exchange_via(connector, |_| reply_json(200, &Value::Null));
            assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
            assert!(error.message().contains("JSON object was required"));
        });
    }

    #[test]
    fn map_a_token_body_missing_the_required_field() {
        each(|connector| {
            let error = exchange_via(connector, |_| {
                reply_json(200, &json!({ "token_type": "bearer" }))
            });
            assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
            assert!(error.message().contains("token exchange failed"));
            assert!(error.message().contains("missing "));
        });
    }

    #[test]
    fn map_a_required_field_of_the_wrong_type() {
        each(|connector| {
            let field = connector.required_field;
            let error = exchange_via(connector, move |_| {
                reply_json(200, &json!({ field: 12345 }))
            });
            assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
            assert!(error.message().contains(&format!("missing {field}")));
        });
    }

    #[test]
    fn map_a_non_200_status() {
        each(|connector| {
            let error = exchange_via(connector, |_| respond(502, None, "gateway blew up"));
            assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
            assert!(error.message().contains("HTTP 502"));
            assert!(error.message().contains("gateway blew up"));
        });
    }

    #[test]
    fn map_an_oauth2_error_body_on_a_non_200_status() {
        each(|connector| {
            let error = exchange_via(connector, |_| {
                reply_json(401, &json!({ "error": "invalid_client" }))
            });
            assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
            assert!(error.message().contains("HTTP 401: \"invalid_client\"."));
            assert!(
                error.message().contains(connector.invalid_client_hint),
                "{}",
                error.message()
            );
            assert!(
                error.message().contains(connector.http_hint),
                "{}",
                error.message()
            );
        });
    }

    #[test]
    fn bound_a_hostile_error_description() {
        each(|connector| {
            let error = exchange_via(connector, |_| {
                reply_json(
                    200,
                    &json!({
                        "error": "invalid_grant",
                        "error_description": format!("\nforged\u{1b}[31m{}", "x".repeat(10_000)),
                    }),
                )
            });
            assert_flat_and_bounded(error.message(), 700);
        });
    }

    #[test]
    fn hint_each_reported_error() {
        each(|connector| {
            for (code, expected) in connector.hints {
                let body = code.map_or_else(|| json!({}), |code| json!({ "error": code }));
                let error = exchange_via(connector, move |_| reply_json(200, &body));
                assert!(
                    error.message().contains(expected),
                    "{} {code:?}: {}",
                    connector.name,
                    error.message()
                );
            }
        });
    }

    #[test]
    fn github_builds_a_profile_from_a_token_exchange() {
        let http = FakeHttp::new(|sent| match sent.path().as_str() {
            "/login/oauth/access_token" => reply_json(
                200,
                &json!({ "access_token": "gh-token", "token_type": "bearer" }),
            ),
            "/user" => reply_json(
                200,
                &json!({ "id": 583231, "login": "octocat", "name": "Octocat" }),
            ),
            "/user/emails" => reply_json(
                200,
                &json!([{ "email": "octocat@example.com", "primary": true, "verified": true }]),
            ),
            _ => not_found(),
        });
        let provider = github(Arc::clone(&http));
        let profile = block_on(provider.fetch_profile(ExternalProfileInput {
            code: "gh-code",
            ..profile_input()
        }))
        .unwrap();
        assert_eq!(profile.provider, "github");
        assert_eq!(profile.subject, "583231");
        assert_eq!(profile.email.as_deref(), Some("octocat@example.com"));
        assert!(profile.email_verified);
        let token = &http.sent()[0];
        assert_eq!(token.form("code").as_deref(), Some("gh-code"));
        assert_eq!(token.form("client_secret").as_deref(), Some("gh-secret"));
    }

    #[test]
    fn discord_builds_a_profile_from_a_token_exchange() {
        let http = FakeHttp::new(|sent| match sent.path().as_str() {
            "/api/oauth2/token" => reply_json(
                200,
                &json!({ "access_token": "discord-token", "token_type": "Bearer" }),
            ),
            "/api/users/@me" => reply_json(
                200,
                &json!({
                    "id": "80351110224678912",
                    "username": "nelly",
                    "email": "nelly@example.com",
                    "verified": true,
                }),
            ),
            _ => not_found(),
        });
        let provider = discord(Arc::clone(&http));
        let profile = block_on(provider.fetch_profile(ExternalProfileInput {
            code: "discord-code",
            ..profile_input()
        }))
        .unwrap();
        assert_eq!(profile.provider, "discord");
        assert_eq!(profile.subject, "80351110224678912");
        assert!(profile.email_verified);
        let token = &http.sent()[0];
        assert_eq!(
            token.form("grant_type").as_deref(),
            Some("authorization_code")
        );
        assert_eq!(
            token.form("client_secret").as_deref(),
            Some("discord-secret")
        );
    }

    #[test]
    fn apple_refuses_a_malformed_id_token_header_before_the_jwks() {
        let http = FakeHttp::new(|sent| match sent.path().as_str() {
            "/auth/token" => reply_json(200, &json!({ "id_token": "not.a.jwt" })),
            _ => reply_json(200, &json!({ "keys": [] })),
        });
        let provider = apple(Arc::clone(&http));
        let error = block_on(provider.fetch_profile(profile_input())).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("[apple]"));
        assert!(error.message().contains("id_token header"));
        assert_eq!(
            http.hits("/auth/keys"),
            0,
            "a malformed header must not reach the JWKS"
        );
    }
}

mod oidc {
    use super::*;

    const ISSUER: &str = "https://sso.example";

    fn oidc_exchange(
        handler: impl Fn(&Sent) -> Result<http::Response<Bytes>, HttpError> + Send + Sync + 'static,
    ) -> ExternalAuthError {
        let http = FakeHttp::new(move |sent| {
            if sent.path().starts_with("/.well-known/") {
                reply_json(
                    200,
                    &json!({
                        "issuer": ISSUER,
                        "authorization_endpoint": format!("{ISSUER}/authorize"),
                        "token_endpoint": format!("{ISSUER}/token"),
                    }),
                )
            } else {
                handler(sent)
            }
        });
        let provider = OidcProvider::new(
            ISSUER,
            "acme-client",
            http,
            OidcProviderOptions::new()
                .with_id("acme-sso")
                .with_client_secret("acme-secret"),
        )
        .unwrap();
        block_on(provider.fetch_profile(ExternalProfileInput {
            code: "the-code",
            redirect_uri: REDIRECT_URI,
            code_verifier: Some("the-verifier"),
            nonce: Some("the-nonce"),
            iss: None,
        }))
        .unwrap_err()
    }

    #[test]
    fn maps_a_provider_html_error_page() {
        let error = oidc_exchange(|_| {
            respond(
                200,
                Some("text/html"),
                "<html><body>Service Unavailable</body></html>",
            )
        });
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("[acme-sso]"));
    }

    #[test]
    fn maps_a_json_null_token_body() {
        let error = oidc_exchange(|_| reply_json(200, &Value::Null));
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("[acme-sso]"));
    }

    #[test]
    fn maps_an_oauth2_error_body() {
        let error = oidc_exchange(|_| {
            reply_json(
                400,
                &json!({ "error": "invalid_grant", "error_description": "code expired" }),
            )
        });
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("invalid_grant"));
        assert!(error.message().contains("code expired"));
    }

    #[test]
    fn maps_a_token_response_that_carries_no_id_token() {
        let error = oidc_exchange(|_| {
            reply_json(
                200,
                &json!({ "access_token": "at", "token_type": "Bearer" }),
            )
        });
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(
            error.message().contains("no id_token"),
            "{}",
            error.message()
        );
    }

    #[test]
    fn maps_a_non_200_status() {
        let error = oidc_exchange(|_| respond(502, None, "gateway blew up"));
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("502"));
    }
}

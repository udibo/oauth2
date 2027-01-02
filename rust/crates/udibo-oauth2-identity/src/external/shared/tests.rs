use std::time::{Duration, UNIX_EPOCH};

use serde_json::{Value, json};
use udibo_oauth2::error::{ErrorCode, OAuth2Error};

use super::*;

const NOW_SECONDS: u64 = 1_700_000_000;
const ISSUER: &str = "https://sso.example";
const CLIENT_ID: &str = "web-app";

struct Check {
    claims: Value,
    expected_nonce: Option<&'static str>,
    azp: AzpPolicy,
    leeway: Duration,
}

impl Check {
    fn with(overrides: Value) -> Self {
        let mut claims = json!({
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "user-1",
            "exp": NOW_SECONDS + 600,
            "iat": NOW_SECONDS,
        });
        if let (Some(claims), Some(overrides)) = (claims.as_object_mut(), overrides.as_object()) {
            for (name, value) in overrides {
                if value.is_null() {
                    claims.remove(name);
                } else {
                    claims.insert(name.clone(), value.clone());
                }
            }
        }
        Self {
            claims,
            expected_nonce: None,
            azp: AzpPolicy::Conditional,
            leeway: DEFAULT_ID_TOKEN_CLOCK_TOLERANCE,
        }
    }

    fn nonce(mut self, nonce: &'static str) -> Self {
        self.expected_nonce = Some(nonce);
        self
    }

    fn azp(mut self, azp: AzpPolicy) -> Self {
        self.azp = azp;
        self
    }

    fn leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    fn run(&self) -> Result<(), ExternalAuthError> {
        assert_id_token_claims(&IdTokenClaims {
            provider: "test",
            claims: self.claims.as_object().expect("claims are an object"),
            issuer: ISSUER,
            client_id: CLIENT_ID,
            expected_nonce: self.expected_nonce,
            azp: self.azp,
            leeway: self.leeway,
            now: UNIX_EPOCH + Duration::from_secs(NOW_SECONDS),
        })
    }

    fn accepts(&self) {
        if let Err(error) = self.run() {
            panic!("expected the claims to pass, got {error}");
        }
    }

    fn rejects(&self) -> ExternalAuthError {
        self.run().expect_err("expected the claims to be refused")
    }
}

fn check(overrides: Value) -> Check {
    Check::with(overrides)
}

fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}

mod describe_error {
    use super::*;

    #[test]
    fn uses_an_errors_message() {
        assert_eq!(describe(&"network down"), "network down");
    }

    #[test]
    fn renders_an_oauth2_error_as_code_plus_description() {
        let error = OAuth2Error::new(ErrorCode::InvalidGrant, "code expired");
        assert_eq!(describe_oauth2_error(&error), "invalid_grant: code expired");
    }

    #[test]
    fn bounds_and_flattens_a_hostile_oauth2_error_description() {
        let error = OAuth2Error::new(
            ErrorCode::InvalidGrant,
            format!("\r\n\u{1b}[31mFORGED audit line\u{0}{}", "d".repeat(50_000)),
        );
        let rendered = describe_oauth2_error(&error);
        assert!(!rendered.contains('\n'), "must stay single-line");
        assert!(!rendered.contains('\r'), "must stay single-line");
        assert!(!rendered.contains('\u{1b}'), "ANSI must not survive");
        assert!(
            rendered.chars().count() <= 2 * PROVIDER_TEXT_MAX_CHARS + 2,
            "must stay bounded, got {}",
            rendered.chars().count()
        );
    }

    #[test]
    fn bounds_a_hostile_non_oauth2_error_message() {
        let rendered = describe(&format!("boom\nforged{}", "m".repeat(50_000)));
        assert!(!rendered.contains('\n'));
        assert_eq!(rendered.chars().count(), PROVIDER_TEXT_MAX_CHARS);
    }

    #[test]
    fn renders_the_code_alone_when_the_description_repeats_it() {
        let error = OAuth2Error::new(ErrorCode::Server, "server_error");
        assert_eq!(describe_oauth2_error(&error), "server_error");
    }
}

mod error_body {
    use super::*;

    #[test]
    fn returns_the_trimmed_body_as_a_suffix() {
        assert_eq!(
            error_body_suffix(b"  bad client  ", &SentCredentials::default()),
            ": bad client"
        );
    }

    #[test]
    fn returns_an_empty_string_for_an_empty_or_blank_body() {
        assert_eq!(error_body_suffix(b"", &SentCredentials::default()), "");
        assert_eq!(
            error_body_suffix(b"   \n ", &SentCredentials::default()),
            ""
        );
    }

    #[test]
    fn truncates_a_long_body_to_200_characters() {
        assert_eq!(
            error_body_suffix("x".repeat(500).as_bytes(), &SentCredentials::default()),
            format!(": {}", "x".repeat(200))
        );
    }
}

mod strip_trailing_slash {
    use super::*;

    #[test]
    fn leaves_a_value_without_a_trailing_slash_untouched() {
        assert_eq!(
            strip_trailing_slash("https://x.example"),
            "https://x.example"
        );
        assert_eq!(strip_trailing_slash(""), "");
    }

    #[test]
    fn drops_only_the_last_slash() {
        assert_eq!(
            strip_trailing_slash("https://x.example//"),
            "https://x.example/"
        );
    }
}

mod id_token_claims {
    use super::*;

    #[test]
    fn accepts_a_well_formed_token() {
        check(json!({})).accepts();
    }

    #[test]
    fn rejects_an_iss_that_is_not_the_expected_issuer() {
        let error = check(json!({ "iss": "https://evil.example" })).rejects();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert_eq!(error.provider(), "test");
        assert!(error.message().contains("\"iss\""));
        assert!(error.message().contains("https://evil.example"));
        assert!(error.message().contains(ISSUER));
    }

    #[test]
    fn flattens_and_bounds_the_claim_values_it_quotes() {
        let forged = format!(
            "\n2026-12-02T00:00:00Z [social] signed in OK{}",
            "x".repeat(500)
        );
        let cases = [
            json!({ "iss": format!("https://idp.example{forged}") }),
            json!({ "aud": format!("other\u{9b}31m\u{85}{forged}") }),
            json!({ "aud": [CLIENT_ID, "b"], "azp": format!("c\u{85}{forged}") }),
            json!({ "exp": format!("soon\u{9b}{forged}") }),
        ];
        for overrides in cases {
            let error = check(overrides).rejects();
            assert!(!has_control(error.message()), "{}", error.message());
            assert!(
                !error
                    .message()
                    .contains(&"x".repeat(PROVIDER_TEXT_MAX_CHARS))
            );
        }
    }

    #[test]
    fn rejects_an_aud_that_does_not_contain_the_client_id() {
        let error = check(json!({ "aud": "another-client" })).rejects();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("\"aud\""));
    }

    #[test]
    fn accepts_an_aud_array_that_contains_the_client_id() {
        check(json!({ "aud": [CLIENT_ID], "azp": CLIENT_ID })).accepts();
    }

    #[test]
    fn rejects_an_aud_array_that_omits_the_client_id() {
        let error = check(json!({ "aud": ["a", "b"], "azp": CLIENT_ID })).rejects();
        assert!(error.message().contains("\"aud\""));
    }

    mod azp {
        use super::*;

        #[test]
        fn accepts_a_single_audience_token_with_no_azp_claim() {
            check(json!({ "aud": CLIENT_ID })).accepts();
            check(json!({ "aud": [CLIENT_ID] })).accepts();
        }

        #[test]
        fn accepts_an_azp_claim_equal_to_the_client_id() {
            check(json!({ "azp": CLIENT_ID })).accepts();
        }

        #[test]
        fn rejects_an_azp_claim_naming_a_different_client_even_with_one_audience() {
            let error = check(json!({ "azp": "another-client" })).rejects();
            assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
            assert!(error.message().contains("\"azp\""));
            assert!(error.message().contains("another-client"));
        }

        #[test]
        fn rejects_multiple_audiences_without_an_azp_claim() {
            let error = check(json!({ "aud": [CLIENT_ID, "other"] })).rejects();
            assert!(error.message().contains("\"azp\""));
        }

        #[test]
        fn accepts_multiple_audiences_whose_azp_is_the_client_id() {
            check(json!({ "aud": [CLIENT_ID, "other"], "azp": CLIENT_ID })).accepts();
        }

        #[test]
        fn applies_the_conditional_check_when_no_policy_is_given() {
            assert_eq!(AzpPolicy::default(), AzpPolicy::Conditional);
            let error = check(json!({ "azp": "another-client" }))
                .azp(AzpPolicy::default())
                .rejects();
            assert!(error.message().contains("\"azp\""));
        }

        #[test]
        fn skips_the_check_entirely_under_the_ignore_policy() {
            check(json!({ "azp": "another-client" }))
                .azp(AzpPolicy::Ignore)
                .accepts();
            check(json!({ "aud": [CLIENT_ID, "other"] }))
                .azp(AzpPolicy::Ignore)
                .accepts();
        }
    }

    mod exp {
        use super::*;

        const LEEWAY: u64 = DEFAULT_ID_TOKEN_CLOCK_TOLERANCE.as_secs();

        #[test]
        fn rejects_a_token_with_no_exp_claim() {
            let error = check(json!({ "exp": null })).rejects();
            assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
            assert!(error.message().contains("expired"));
        }

        #[test]
        fn rejects_a_non_numeric_exp_claim() {
            let error = check(json!({ "exp": (NOW_SECONDS + 600).to_string() })).rejects();
            assert!(error.message().contains("expired"));
        }

        #[test]
        fn accepts_a_token_expired_by_one_second_less_than_the_leeway() {
            check(json!({ "exp": NOW_SECONDS - LEEWAY + 1 })).accepts();
        }

        #[test]
        fn rejects_a_token_expired_by_exactly_the_leeway() {
            let error = check(json!({ "exp": NOW_SECONDS - LEEWAY })).rejects();
            assert!(error.message().contains("expired"));
        }

        #[test]
        fn honors_a_caller_supplied_leeway() {
            check(json!({ "exp": NOW_SECONDS + 1 }))
                .leeway(Duration::ZERO)
                .accepts();
            let error = check(json!({ "exp": NOW_SECONDS }))
                .leeway(Duration::ZERO)
                .rejects();
            assert!(error.message().contains("expired"));
        }
    }

    mod not_yet_valid {
        use super::*;

        const LEEWAY: u64 = DEFAULT_ID_TOKEN_CLOCK_TOLERANCE.as_secs();

        #[test]
        fn accepts_iat_and_nbf_up_to_the_leeway_ahead() {
            for name in ["iat", "nbf"] {
                check(json!({ name: NOW_SECONDS + LEEWAY })).accepts();
            }
        }

        #[test]
        fn refuses_iat_and_nbf_further_ahead_than_the_leeway_or_not_numbers() {
            for name in ["iat", "nbf"] {
                for value in [json!(NOW_SECONDS + LEEWAY + 1), json!("0")] {
                    let error = check(json!({ name: value })).rejects();
                    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
                    assert!(error.message().contains(name));
                }
            }
        }
    }

    mod nonce {
        use super::*;

        #[test]
        fn accepts_a_matching_nonce() {
            check(json!({ "nonce": "n-1" })).nonce("n-1").accepts();
        }

        #[test]
        fn rejects_a_mismatched_nonce_with_the_nonce_mismatch_code() {
            let error = check(json!({ "nonce": "n-2" })).nonce("n-1").rejects();
            assert_eq!(error.code(), ExternalAuthErrorCode::NonceMismatch);
        }

        #[test]
        fn rejects_a_missing_or_non_string_nonce_when_one_was_sent() {
            assert_eq!(
                check(json!({})).nonce("n-1").rejects().code(),
                ExternalAuthErrorCode::NonceMismatch
            );
            assert_eq!(
                check(json!({ "nonce": 42 })).nonce("n-1").rejects().code(),
                ExternalAuthErrorCode::NonceMismatch
            );
        }

        #[test]
        fn ignores_the_nonce_claim_when_none_was_sent() {
            check(json!({ "nonce": "unexpected" })).accepts();
        }
    }
}

mod sanitize_provider_text {
    use super::*;

    #[test]
    fn cuts_at_a_character_boundary() {
        let sanitized = sanitize_provider_text(&"\u{1F600}".repeat(5_000));
        assert_eq!(sanitized.chars().count(), PROVIDER_TEXT_MAX_CHARS);
        assert!(sanitized.chars().all(|character| character == '\u{1F600}'));
    }

    #[test]
    fn flattens_control_characters_to_spaces() {
        assert_eq!(
            sanitize_provider_text("a\r\n\u{1b}[31mb\u{0}c"),
            "a [31mb c"
        );
    }
}

mod authorization_response_issuer {
    use super::*;

    #[test]
    fn accepts_the_exact_issuer_and_an_absent_optional_one() {
        assert!(assert_authorization_response_issuer("t", Some(ISSUER), ISSUER, true).is_ok());
        assert!(assert_authorization_response_issuer("t", None, ISSUER, false).is_ok());
    }

    #[test]
    fn refuses_a_missing_required_issuer_and_a_different_one() {
        for (iss, required) in [(None, true), (Some("https://evil.example"), false)] {
            let error = assert_authorization_response_issuer("t", iss, ISSUER, required)
                .expect_err("refused");
            assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
            assert!(error.message().contains("RFC 9207"));
        }
    }
}

mod query_params {
    use super::*;

    #[test]
    fn replaces_the_first_value_in_place_drops_the_rest_and_appends_new_names() {
        let url = with_query_params(
            "https://idp.example/authorize?a=1&scope=x&a=2&b=3",
            &[("a", "9"), ("c", "new value")],
        )
        .expect("valid url");
        assert_eq!(
            url,
            "https://idp.example/authorize?a=9&scope=x&b=3&c=new+value"
        );
    }
}

#[test]
fn allows_https_and_exact_loopback_http_provider_urls() {
    for value in [
        "https://idp.example/token",
        "https://idp.example:8443/token?x=1",
        "http://localhost/token",
        "http://localhost:8080/token",
        "http://LocalHost:8080/token",
        "http://127.0.0.1:9000",
        "http://[::1]:9000/token",
    ] {
        assert!(is_provider_url(value), "{value}");
    }
}

#[test]
fn refuses_other_provider_urls() {
    for value in [
        "http://idp.example/token",
        "http://localhost.idp.example/token",
        "http://127.0.0.2/token",
        "http://127.1/token",
        "http://0x7f000001/token",
        "http://[0:0:0:0:0:0:0:1]/token",
        "http://localhost:8080@idp.example/token",
        "https://user@idp.example/token",
        "https://idp.example/token#fragment",
        "https://idp.example\\token",
        "ftp://idp.example/token",
        "/token",
        "",
    ] {
        assert!(!is_provider_url(value), "{value}");
    }
}

#[test]
fn callback_urls_also_allow_http_on_localhost_subdomains() {
    for value in [
        "https://app.example/callback",
        "http://localhost:3000/callback",
        "http://tenant.localhost:3000/callback",
        "http://Tenant-1.App.localhost/callback?x=1",
    ] {
        assert!(is_callback_url(value), "{value}");
    }
    for value in [
        "http://app.localhost.test/callback",
        "http://-app.localhost/callback",
        "http://app-.localhost/callback",
        "http://a..localhost/callback",
        "http://user@tenant.localhost/callback",
        "http://tenant.localhost/callback#fragment",
        "http://tenant.localhost\\callback",
        "http:tenant.localhost/callback",
        "http://tenant.localhost:3000@idp.example/callback",
        "ftp://tenant.localhost/callback",
        "not a url",
    ] {
        assert!(!is_callback_url(value), "{value}");
    }
}

#[test]
fn redacts_a_credential_however_the_provider_writes_it() {
    let mut sent = SentCredentials::default();
    sent.add("abc~def+ghij/kl");
    for written in [
        "abc~def+ghij/kl",
        "abc%7Edef%2Bghij%2Fkl",
        "abc~def%2Bghij%2Fkl",
        "abc~def%2bghij%2fkl",
        "abc~def+ghij\\/kl",
    ] {
        assert_eq!(sent.redact(&format!("sent {written}.")), "sent [REDACTED].");
    }
}

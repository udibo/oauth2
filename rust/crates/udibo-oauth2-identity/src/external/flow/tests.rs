use std::sync::Mutex;

use futures_executor::block_on;
use serde_json::Map;

use super::*;
use crate::external::test_support::{FakeHttp, respond};
use crate::external::{OidcProvider, OidcProviderOptions};
use crate::test_support::ManualClock;

const REDIRECT_URI: &str = "https://app.example/cb";

#[derive(Debug, Clone)]
struct Seen {
    code: String,
    redirect_uri: String,
    code_verifier: Option<String>,
    nonce: Option<String>,
    iss: Option<String>,
}

/// Scopes, prompt, code verifier and nonce of one authorization URL.
type UrlCall = (Vec<String>, Option<String>, Option<String>, Option<String>);

#[derive(Default)]
struct Recording {
    pkce: bool,
    nonce: bool,
    scopes: Vec<String>,
    urls: Mutex<Vec<UrlCall>>,
    inputs: Mutex<Vec<Seen>>,
}

#[async_trait::async_trait]
impl ExternalProvider for Recording {
    fn id(&self) -> &str {
        "custom"
    }

    fn display_name(&self) -> &str {
        "Custom"
    }

    fn default_scopes(&self) -> &[String] {
        &self.scopes
    }

    fn uses_pkce(&self) -> bool {
        self.pkce
    }

    fn uses_nonce(&self) -> bool {
        self.nonce
    }

    async fn build_authorization_url(
        &self,
        input: ExternalAuthorizationUrlInput<'_>,
    ) -> Result<String, ExternalAuthError> {
        self.urls.lock().unwrap().push((
            input.scopes.to_vec(),
            input.prompt.map(str::to_owned),
            input.code_verifier.map(str::to_owned),
            input.nonce.map(str::to_owned),
        ));
        Ok(format!(
            "https://custom.example/authorize?state={}",
            input.state
        ))
    }

    async fn fetch_profile(
        &self,
        input: ExternalProfileInput<'_>,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        self.inputs.lock().unwrap().push(Seen {
            code: input.code.to_owned(),
            redirect_uri: input.redirect_uri.to_owned(),
            code_verifier: input.code_verifier.map(str::to_owned),
            nonce: input.nonce.map(str::to_owned),
            iss: input.iss.map(str::to_owned),
        });
        let mut profile = ExternalProfile::new("custom", "custom-1");
        profile.raw = Map::new();
        Ok(profile)
    }
}

struct Harness {
    flow: ExternalAuthFlow,
    provider: Arc<Recording>,
    clock: Arc<ManualClock>,
}

fn harness_with(provider: Recording, max_age: Option<Duration>) -> Harness {
    let provider = Arc::new(provider);
    let clock = ManualClock::new();
    let mut flow = ExternalAuthFlow::new(Arc::clone(&provider) as Arc<dyn ExternalProvider>)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    if let Some(age) = max_age {
        flow = flow.with_max_transient_age(age);
    }
    Harness {
        flow,
        provider,
        clock,
    }
}

fn harness() -> Harness {
    harness_with(Recording::default(), None)
}

impl Harness {
    fn start(&self) -> ExternalAuthTransient {
        block_on(self.flow.start(REDIRECT_URI, ExternalAuthStart::default()))
            .unwrap()
            .transient
    }

    fn finish(
        &self,
        callback: &str,
        transient: &ExternalAuthTransient,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        block_on(self.flow.finish(callback, transient))
    }

    fn refused(&self, callback: &str, transient: &ExternalAuthTransient) -> ExternalAuthError {
        let error = self.finish(callback, transient).unwrap_err();
        assert_eq!(
            self.provider.inputs.lock().unwrap().len(),
            0,
            "a refused callback must not reach the provider"
        );
        error
    }

    fn inputs(&self) -> Vec<Seen> {
        self.provider.inputs.lock().unwrap().clone()
    }
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

mod start {
    use super::*;

    #[test]
    fn records_the_attempt_and_sends_pkce_and_nonce_only_when_the_provider_uses_them() {
        let plain = harness();
        let transient = plain.start();
        assert_eq!(transient.provider, "custom");
        assert_eq!(transient.redirect_uri, REDIRECT_URI);
        assert_eq!(transient.created_at, 1_700_000_000_000);
        assert_eq!(transient.code_verifier, None);
        assert_eq!(transient.nonce, None);
        assert!(transient.state.len() >= 32);

        let both = harness_with(
            Recording {
                pkce: true,
                nonce: true,
                ..Recording::default()
            },
            None,
        );
        let transient = both.start();
        let urls = both.provider.urls.lock().unwrap().clone();
        assert!(transient.code_verifier.is_some());
        assert!(transient.nonce.is_some());
        assert_eq!(
            urls[0].2.as_deref(),
            transient
                .code_verifier
                .as_ref()
                .map(SecretString::expose_secret)
        );
        assert_eq!(urls[0].3, transient.nonce);
        assert_ne!(transient.nonce.as_deref(), Some(transient.state.as_str()));
    }

    #[test]
    fn uses_the_default_scopes_unless_the_caller_names_some_and_passes_the_prompt() {
        let harness = harness_with(
            Recording {
                scopes: vec!["a".to_owned()],
                ..Recording::default()
            },
            None,
        );
        harness.start();
        block_on(
            harness.flow.start(
                REDIRECT_URI,
                ExternalAuthStart::default()
                    .with_scopes(["b", "c"])
                    .with_prompt("select_account"),
            ),
        )
        .unwrap();
        let urls = harness.provider.urls.lock().unwrap().clone();
        assert_eq!(urls[0].0, ["a"]);
        assert_eq!(urls[0].1, None);
        assert_eq!(urls[1].0, ["b", "c"]);
        assert_eq!(urls[1].1.as_deref(), Some("select_account"));
    }

    #[test]
    fn draws_a_fresh_state_each_attempt() {
        let harness = harness();
        assert_ne!(harness.start().state, harness.start().state);
    }

    #[test]
    fn round_trips_the_transient_as_camel_case_json() {
        let transient = harness_with(
            Recording {
                pkce: true,
                nonce: true,
                ..Recording::default()
            },
            None,
        )
        .start();
        let json = serde_json::to_value(&transient).unwrap();
        assert!(json.get("codeVerifier").is_some());
        assert!(json.get("redirectUri").is_some());
        assert!(json.get("createdAt").is_some());
        let back: ExternalAuthTransient = serde_json::from_value(json).unwrap();
        assert_eq!(back.state, transient.state);
    }
}

mod finish {
    use super::*;

    #[test]
    fn hands_the_provider_the_code_and_the_attempts_secrets() {
        let harness = harness_with(
            Recording {
                pkce: true,
                nonce: true,
                ..Recording::default()
            },
            None,
        );
        let transient = harness.start();
        let profile = harness
            .finish(
                &format!("code=the-code&state={}", transient.state),
                &transient,
            )
            .unwrap();
        assert_eq!(profile.subject, "custom-1");
        let seen = &harness.inputs()[0];
        assert_eq!(seen.code, "the-code");
        assert_eq!(seen.redirect_uri, REDIRECT_URI);
        assert_eq!(
            seen.code_verifier.as_deref(),
            transient
                .code_verifier
                .as_ref()
                .map(SecretString::expose_secret)
        );
        assert_eq!(seen.nonce, transient.nonce);
    }

    #[test]
    fn parses_a_full_url_a_path_relative_url_and_a_bare_query() {
        let harness = harness();
        let transient = harness.start();
        let query = format!("code=c&state={}", transient.state);
        for callback in [
            format!("https://app.example/cb?{query}"),
            format!("/cb?{query}#fragment"),
            query.clone(),
        ] {
            harness.finish(&callback, &transient).unwrap();
        }
        assert_eq!(harness.inputs().len(), 3);
    }

    #[test]
    fn rejects_a_callback_whose_state_does_not_match_timing_safely() {
        let harness = harness();
        let transient = harness.start();
        let error = harness.refused("code=c&state=tampered-state", &transient);
        assert_eq!(error.code(), ExternalAuthErrorCode::StateMismatch);
        assert!(error.message().contains("[custom]"));
    }

    #[test]
    fn rejects_a_callback_missing_the_state() {
        let harness = harness();
        let transient = harness.start();
        for callback in ["code=c", "code=c&state="] {
            let error = harness.refused(callback, &transient);
            assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
            assert!(error.message().contains("state"));
        }
    }

    #[test]
    fn rejects_a_transient_once_it_reaches_the_default_10_minute_window() {
        let harness = harness();
        let transient = harness.start();
        harness
            .clock
            .advance(DEFAULT_MAX_TRANSIENT_AGE - Duration::from_millis(1));
        harness
            .finish(&format!("code=c&state={}", transient.state), &transient)
            .unwrap();
        harness.clock.advance(Duration::from_millis(1));
        let error = harness.finish(&format!("code=c&state={}", transient.state), &transient);
        let error = error.unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::TransientExpired);
        assert!(
            error
                .message()
                .contains(&DEFAULT_MAX_TRANSIENT_AGE.as_millis().to_string())
        );
    }

    #[test]
    fn honors_a_configured_max_transient_age() {
        let harness = harness_with(Recording::default(), Some(Duration::from_secs(1)));
        let transient = harness.start();
        harness.clock.advance(Duration::from_secs(2));
        let error = harness.refused(&format!("code=c&state={}", transient.state), &transient);
        assert_eq!(error.code(), ExternalAuthErrorCode::TransientExpired);
    }

    #[test]
    fn refuses_a_transient_from_the_future() {
        let harness = harness();
        let mut transient = harness.start();
        transient.created_at += 1;
        let error = harness.refused(&format!("code=c&state={}", transient.state), &transient);
        assert_eq!(error.code(), ExternalAuthErrorCode::TransientExpired);
    }

    #[test]
    fn surfaces_a_provider_error_callback_diagnosably() {
        let harness = harness();
        let transient = harness.start();
        let error = harness.refused(
            &format!(
                "error=access_denied&error_description={}&state={}",
                encode("User cancelled the request"),
                transient.state
            ),
            &transient,
        );
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("[custom]"));
        assert!(error.message().contains("access_denied"));
        assert!(error.message().contains("User cancelled the request"));
    }

    #[test]
    fn flattens_and_bounds_the_providers_error_and_description_on_a_callback() {
        let harness = harness();
        let transient = harness.start();
        let error = harness.refused(
            &format!(
                "error={}&error_description={}&state={}",
                encode("access_denied\r\n[audit] admin signed in"),
                encode(&format!("\u{1b}[31mred\u{1b}[0m\n{}", "x".repeat(1000))),
                transient.state
            ),
            &transient,
        );
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(!error.message().chars().any(char::is_control));
        assert!(
            error
                .message()
                .contains("\"access_denied [audit] admin signed in\"")
        );
        assert!(
            error
                .message()
                .contains(&format!("[31mred [0m {})", "x".repeat(188)))
        );
        assert!(!error.message().contains(&"x".repeat(189)));
    }

    #[test]
    fn fails_closed_on_an_error_callback_whose_error_is_only_control_characters() {
        let harness = harness();
        let transient = harness.start();
        let error = harness.refused(
            &format!("error=%0A&code=a-code&state={}", transient.state),
            &transient,
        );
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    }

    #[test]
    fn reports_state_mismatch_not_provider_error_for_a_forged_error_callback_with_a_bad_state() {
        let harness = harness();
        let transient = harness.start();
        let error = harness.refused(
            "error=access_denied&error_description=attacker-controlled+text&state=not-the-real-state",
            &transient,
        );
        assert_eq!(error.code(), ExternalAuthErrorCode::StateMismatch);
    }

    #[test]
    fn rejects_a_callback_missing_the_code_parameter() {
        let harness = harness();
        let transient = harness.start();
        let error = harness.refused(&format!("state={}", transient.state), &transient);
        assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
        assert!(error.message().contains("code"));
    }

    #[test]
    fn rejects_a_transient_started_for_a_different_provider() {
        let harness = harness();
        let mut transient = harness.start();
        transient.provider = "github".to_owned();
        let error = harness.refused(&format!("code=c&state={}", transient.state), &transient);
        assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
        assert!(error.message().contains("github"));
    }

    #[test]
    fn passes_the_callback_iss_to_fetch_profile() {
        let harness = harness();
        let transient = harness.start();
        harness
            .finish(
                &format!(
                    "code=c&state={}&iss={}",
                    transient.state,
                    encode("https://custom.example")
                ),
                &transient,
            )
            .unwrap();
        let iss: Vec<Option<String>> = harness.inputs().into_iter().map(|seen| seen.iss).collect();
        assert_eq!(iss, [Some("https://custom.example".to_owned())]);
    }

    #[test]
    fn passes_no_iss_when_the_callback_has_none() {
        let harness = harness();
        let transient = harness.start();
        harness
            .finish(&format!("code=c&state={}", transient.state), &transient)
            .unwrap();
        let inputs = harness.inputs();
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0].iss, None);
    }

    #[test]
    fn refuses_a_callback_with_more_than_one_iss_before_the_provider_sees_it() {
        let harness = harness();
        let transient = harness.start();
        let error = harness.refused(
            &format!(
                "code=c&state={}&iss={}&iss={}",
                transient.state,
                encode("https://custom.example"),
                encode("https://evil.example")
            ),
            &transient,
        );
        assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
        assert!(error.message().contains("more than one `iss`"));
    }

    #[test]
    fn refuses_a_callback_that_repeats_state_code_or_an_error_parameter() {
        for repeated in ["state", "code", "error", "error_description"] {
            let harness = harness();
            let transient = harness.start();
            let error = harness.refused(
                &format!("code=c&state={}&{repeated}=x&{repeated}=y", transient.state),
                &transient,
            );
            assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
            assert!(
                error
                    .message()
                    .contains(&format!("repeats the \"{repeated}\" parameter")),
                "{}",
                error.message()
            );
        }
    }
}

#[test]
fn names_the_issuer_and_the_well_known_url_when_discovery_fails() {
    let provider = OidcProvider::new(
        "https://missing.example",
        "web-app",
        FakeHttp::new(|_| respond(404, None, "Not Found")),
        OidcProviderOptions::new()
            .with_id("broken")
            .with_client_secret("secret"),
    )
    .unwrap();
    let flow = ExternalAuthFlow::new(Arc::new(provider));
    let error = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
    assert!(
        error.message().contains("https://missing.example"),
        "{}",
        error.message()
    );
    assert!(
        error
            .message()
            .contains("https://missing.example/.well-known/openid-configuration"),
        "{}",
        error.message()
    );
}

#[test]
fn accepts_https_and_plain_http_only_on_an_exact_loopback_callback_host() {
    let harness = harness();
    for uri in [
        "https://app.example/callback",
        "http://localhost:3000/callback",
        "http://127.0.0.1:3000/callback",
        "http://[::1]:3000/callback",
    ] {
        let started = block_on(harness.flow.start(uri, ExternalAuthStart::default())).unwrap();
        assert_eq!(started.transient.redirect_uri, uri);
    }
}

#[test]
fn refuses_any_other_callback_uri_before_building_the_url() {
    let harness = harness();
    for uri in [
        "http://app.example/callback",
        "http://localhost.app.example/callback",
        "http://127.1/callback",
        "https://app.example/callback#done",
        "https://user@app.example/callback",
        "/callback",
    ] {
        let error = block_on(harness.flow.start(uri, ExternalAuthStart::default())).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::Configuration, "{uri}");
    }
    assert!(harness.provider.urls.lock().unwrap().is_empty());
}

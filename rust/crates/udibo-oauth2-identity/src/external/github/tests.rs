use futures_executor::block_on;
use serde_json::json;
use udibo_oauth2::transport::HttpError;

use super::*;
use crate::external::test_support::{FakeHttp, Sent, json as reply_json, respond};
use crate::external::{ExternalAuthFlow, ExternalAuthStart};

const CLIENT_ID: &str = "github-client-id";
const CLIENT_SECRET: &str = "github-client-secret";
const REDIRECT_URI: &str = "https://app.example/auth/social/github/callback";

fn octocat() -> Value {
    json!({
        "id": 583231,
        "login": "octocat",
        "name": "The Octocat",
        "avatar_url": "https://avatars.example/octocat.png",
        "email": null,
    })
}

#[derive(Default)]
struct Stub {
    token_response: Option<Value>,
    token_status: Option<u16>,
    token_body: Option<&'static str>,
    user: Option<Value>,
    emails: Option<Value>,
    emails_status: Option<u16>,
}

fn stub(options: Stub) -> Arc<FakeHttp> {
    FakeHttp::new(move |sent| match sent.url.as_str() {
        GITHUB_TOKEN_URL => match options.token_status {
            Some(status) => respond(status, None, options.token_body.unwrap_or_default()),
            None => reply_json(
                200,
                options
                    .token_response
                    .as_ref()
                    .unwrap_or(&json!({ "access_token": "gh-token", "token_type": "bearer" })),
            ),
        },
        GITHUB_USER_URL => reply_json(200, options.user.as_ref().unwrap_or(&octocat())),
        GITHUB_EMAILS_URL => match options.emails_status {
            Some(status) => respond(status, None, "Forbidden"),
            None => reply_json(200, options.emails.as_ref().unwrap_or(&json!([]))),
        },
        other => panic!("unexpected request: {} {other}", sent.method),
    })
}

fn provider(http: &Arc<FakeHttp>) -> GithubProvider {
    GithubProvider::new(
        CLIENT_ID,
        CLIENT_SECRET,
        Arc::clone(http) as Arc<dyn HttpClient>,
    )
}

fn param(url: &str, name: &str) -> Option<String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

fn token_request(http: &FakeHttp) -> Sent {
    http.sent()
        .into_iter()
        .find(|sent| sent.url == GITHUB_TOKEN_URL)
        .unwrap()
}

fn sign_in(http: &Arc<FakeHttp>) -> Result<ExternalProfile, ExternalAuthError> {
    let flow = ExternalAuthFlow::new(Arc::new(provider(http)));
    let started = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
    let parsed = url::Url::parse(&started.url).unwrap();
    assert_eq!(
        format!("{}{}", parsed.origin().ascii_serialization(), parsed.path()),
        GITHUB_AUTHORIZE_URL
    );
    assert_eq!(
        param(&started.url, "scope").as_deref(),
        Some("read:user user:email")
    );
    assert_eq!(started.transient.nonce, None);
    block_on(flow.finish(
        &format!("code=gh-code&state={}", started.transient.state),
        &started.transient,
    ))
}

#[test]
fn sends_no_pkce_parameters_for_an_attempt_that_has_no_verifier() {
    let http = stub(Stub::default());
    let provider = provider(&http);
    let scopes = vec!["read:user".to_owned()];
    let url = block_on(
        provider.build_authorization_url(ExternalAuthorizationUrlInput {
            redirect_uri: REDIRECT_URI,
            state: "s",
            code_verifier: None,
            nonce: None,
            scopes: &scopes,
            prompt: None,
        }),
    )
    .unwrap();
    assert_eq!(param(&url, "code_challenge"), None);
    assert_eq!(param(&url, "code_challenge_method"), None);
    block_on(provider.fetch_profile(ExternalProfileInput {
        code: "gh-code",
        redirect_uri: REDIRECT_URI,
        code_verifier: None,
        nonce: None,
        iss: None,
    }))
    .unwrap();
    assert_eq!(token_request(&http).form("code_verifier"), None);
}

#[test]
fn sends_no_pkce_challenge_for_an_empty_verifier() {
    let provider = provider(&stub(Stub::default()));
    let url = block_on(
        provider.build_authorization_url(ExternalAuthorizationUrlInput {
            redirect_uri: REDIRECT_URI,
            state: "s",
            code_verifier: Some(""),
            nonce: None,
            scopes: &[],
            prompt: None,
        }),
    )
    .unwrap();
    assert_eq!(param(&url, "code_challenge"), None);
}

#[test]
fn binds_the_code_to_the_sign_in_attempt_with_an_s256_pkce_challenge_and_verifier() {
    let http = stub(Stub::default());
    let flow = ExternalAuthFlow::new(Arc::new(provider(&http)));
    let started = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
    let verifier = started
        .transient
        .code_verifier
        .clone()
        .expect("the transient must carry a verifier");
    assert_eq!(
        param(&started.url, "code_challenge"),
        Some(generate_code_challenge(verifier.expose_secret()))
    );
    assert_eq!(
        param(&started.url, "code_challenge_method").as_deref(),
        Some("S256")
    );
    block_on(flow.finish(
        &format!("code=gh-code&state={}", started.transient.state),
        &started.transient,
    ))
    .unwrap();
    assert_eq!(
        token_request(&http).form("code_verifier"),
        Some(verifier.expose_secret().to_owned())
    );
}

#[test]
fn selects_the_verified_primary_email_from_user_emails() {
    let http = stub(Stub {
        emails: Some(json!([
            { "email": "octocat@users.noreply.github.com", "primary": false, "verified": true },
            { "email": "octocat@example.com", "primary": true, "verified": true },
        ])),
        ..Stub::default()
    });
    let profile = sign_in(&http).unwrap();
    assert_eq!(profile.provider, "github");
    assert_eq!(profile.subject, "583231");
    assert_eq!(profile.email.as_deref(), Some("octocat@example.com"));
    assert!(profile.email_verified);
    assert_eq!(profile.name.as_deref(), Some("The Octocat"));
    assert_eq!(
        profile.picture.as_deref(),
        Some("https://avatars.example/octocat.png")
    );
    assert_eq!(profile.raw["login"], "octocat");
    assert!(profile.raw["emails"].is_array());
    let token = token_request(&http);
    assert_eq!(token.header("accept").as_deref(), Some("application/json"));
    assert_eq!(token.form("client_id").as_deref(), Some(CLIENT_ID));
    assert_eq!(token.form("client_secret").as_deref(), Some(CLIENT_SECRET));
    assert_eq!(token.form("code").as_deref(), Some("gh-code"));
    assert_eq!(token.form("redirect_uri").as_deref(), Some(REDIRECT_URI));
}

#[test]
fn prefers_a_verified_address_then_the_first_when_none_is_primary() {
    let http = stub(Stub {
        emails: Some(json!([
            { "email": "first@example.com", "primary": false, "verified": false },
            { "email": "verified@example.com", "primary": false, "verified": true },
        ])),
        ..Stub::default()
    });
    let profile = sign_in(&http).unwrap();
    assert_eq!(profile.email.as_deref(), Some("verified@example.com"));
    assert!(profile.email_verified);

    let http = stub(Stub {
        emails: Some(json!([
            { "email": "first@example.com", "primary": false, "verified": false },
            { "email": "second@example.com", "primary": false, "verified": false },
        ])),
        ..Stub::default()
    });
    let profile = sign_in(&http).unwrap();
    assert_eq!(profile.email.as_deref(), Some("first@example.com"));
    assert!(!profile.email_verified);
}

#[test]
fn reports_email_verified_false_when_the_primary_email_is_unverified() {
    let http = stub(Stub {
        emails: Some(
            json!([{ "email": "octocat@example.com", "primary": true, "verified": false }]),
        ),
        ..Stub::default()
    });
    let profile = sign_in(&http).unwrap();
    assert_eq!(profile.email.as_deref(), Some("octocat@example.com"));
    assert!(!profile.email_verified);
}

fn with_public_email() -> Value {
    let mut user = octocat();
    user["email"] = json!("octocat@public.example");
    user
}

#[test]
fn falls_back_to_the_public_profile_email_unverified_when_user_emails_is_unavailable() {
    let http = stub(Stub {
        user: Some(with_public_email()),
        emails_status: Some(403),
        ..Stub::default()
    });
    let profile = sign_in(&http).unwrap();
    assert_eq!(profile.email.as_deref(), Some("octocat@public.example"));
    assert!(!profile.email_verified);
}

#[test]
fn ignores_user_emails_entries_that_carry_no_string_email() {
    let http = stub(Stub {
        emails: Some(json!([
            null,
            "octocat@example.com",
            { "primary": true, "verified": true },
            { "email": "octocat@example.com", "primary": true, "verified": true },
        ])),
        ..Stub::default()
    });
    let profile = sign_in(&http).unwrap();
    assert_eq!(profile.email.as_deref(), Some("octocat@example.com"));
    assert!(profile.email_verified);
}

#[test]
fn falls_back_to_the_public_email_when_every_user_emails_entry_is_malformed() {
    let http = stub(Stub {
        user: Some(with_public_email()),
        emails: Some(json!([null, { "verified": true }])),
        ..Stub::default()
    });
    let profile = sign_in(&http).unwrap();
    assert_eq!(profile.email.as_deref(), Some("octocat@public.example"));
    assert!(!profile.email_verified);
}

#[test]
fn falls_back_to_the_public_email_when_user_emails_returns_a_non_array_body() {
    let http = stub(Stub {
        user: Some(with_public_email()),
        emails: Some(json!({ "message": "Not Found" })),
        ..Stub::default()
    });
    let profile = sign_in(&http).unwrap();
    assert_eq!(profile.email.as_deref(), Some("octocat@public.example"));
    assert!(!profile.email_verified);
}

#[test]
fn wraps_a_network_failure_instead_of_leaking_it() {
    let http = FakeHttp::new(|_| Err(HttpError::transport(std::io::Error::other("network down"))));
    let flow = ExternalAuthFlow::new(Arc::new(provider(&http)));
    let started = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
    let error = block_on(flow.finish(
        &format!("code=gh-code&state={}", started.transient.state),
        &started.transient,
    ))
    .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("[github]"));
}

#[test]
fn keeps_the_upstream_body_when_the_token_endpoint_fails_with_an_http_error() {
    let error = sign_in(&stub(Stub {
        token_status: Some(502),
        token_body: Some("upstream unavailable"),
        ..Stub::default()
    }))
    .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("HTTP 502"));
    assert!(error.message().contains("upstream unavailable"));
}

#[test]
fn surfaces_a_token_endpoint_error_body_diagnosably() {
    let error = sign_in(&stub(Stub {
        token_response: Some(json!({
            "error": "bad_verification_code",
            "error_description": "The code passed is incorrect or expired.",
        })),
        ..Stub::default()
    }))
    .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
    assert!(error.message().contains("[github]"));
    assert!(error.message().contains("bad_verification_code"));
    assert!(
        error
            .message()
            .contains("The code passed is incorrect or expired.")
    );
    assert!(error.message().contains("start"));
}

#[test]
fn refuses_a_user_without_an_id() {
    let mut user = octocat();
    user.as_object_mut().unwrap().remove("id");
    let error = sign_in(&stub(Stub {
        user: Some(user),
        ..Stub::default()
    }))
    .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
}

#[test]
fn refuses_a_user_id_that_is_not_a_positive_integer() {
    for id in [
        json!("octocat"),
        json!(0),
        json!(-1),
        json!(1.5),
        json!("0583231"),
    ] {
        let http = stub(Stub {
            user: Some(json!({ "id": id, "login": "octocat" })),
            ..Stub::default()
        });
        let error = sign_in(&http).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError, "{id}");
    }
}

#[test]
fn accepts_a_user_id_given_as_decimal_text() {
    let http = stub(Stub {
        user: Some(json!({ "id": "583231", "login": "octocat" })),
        ..Stub::default()
    });
    assert_eq!(sign_in(&http).unwrap().subject, "583231");
}

#[test]
fn does_not_request_the_email_list_when_the_user_cannot_be_read() {
    let http = FakeHttp::new(|sent| match sent.url.as_str() {
        GITHUB_TOKEN_URL => reply_json(200, &json!({ "access_token": "gh-token" })),
        _ => respond(401, None, "no"),
    });
    sign_in(&http).unwrap_err();
    let urls: Vec<String> = http.sent().iter().map(|sent| sent.url.clone()).collect();
    assert_eq!(urls, [GITHUB_TOKEN_URL, GITHUB_USER_URL]);
}

#[test]
fn refuses_a_callback_iss_other_than_github_before_redeeming_the_code() {
    let http = stub(Stub::default());
    let flow = ExternalAuthFlow::new(Arc::new(provider(&http)));
    let started = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
    let error = block_on(flow.finish(
        &format!(
            "code=gh-code&state={}&iss=https%3A%2F%2Fevil.example",
            started.transient.state
        ),
        &started.transient,
    ))
    .unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
    assert!(http.sent().is_empty());
}

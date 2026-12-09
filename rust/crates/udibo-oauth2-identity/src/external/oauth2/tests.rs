use futures_executor::block_on;
use serde_json::json;
use udibo_oauth2::transport::HttpError;

use super::*;
use crate::external::test_support::{FakeHttp, json as reply_json, not_found, respond};
use crate::external::{ExternalAuthFlow, ExternalAuthStart, ExternalAuthTransient};

const REDIRECT_URI: &str = "https://app.example/auth/social/acme/callback";
const ISSUER: &str = "https://acme.example";

fn param(url: &str, name: &str) -> Vec<String> {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .filter(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
        .collect()
}

fn one(url: &str, name: &str) -> Option<String> {
    param(url, name).into_iter().next()
}

fn by_user_id() -> OAuth2ProfileMapper {
    Arc::new(
        |profile: &Map<String, Value>, _: &OAuth2TokenResult| OAuth2ProfileMapping {
            subject: string_member(profile, "user_id").unwrap_or_default(),
            ..OAuth2ProfileMapping::default()
        },
    )
}

fn acme(http: Arc<FakeHttp>) -> OAuth2Provider {
    OAuth2Provider::new(
        "acme",
        "Acme",
        OAuth2Endpoints::new(
            format!("{ISSUER}/oauth/authorize"),
            format!("{ISSUER}/oauth/token"),
        ),
        "acme-client-id",
        "acme-client-secret",
        by_user_id(),
        http,
    )
    .with_scopes(["profile"])
}

fn token_only() -> Arc<FakeHttp> {
    FakeHttp::new(|sent| {
        if sent.url == format!("{ISSUER}/oauth/token") {
            reply_json(
                200,
                &json!({ "access_token": "acme-token", "user_id": "acme-1" }),
            )
        } else {
            panic!("unexpected request: {}", sent.url)
        }
    })
}

fn start(flow: &ExternalAuthFlow) -> (String, ExternalAuthTransient) {
    let started = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
    (started.url, started.transient)
}

mod authorize_url {
    use super::*;

    #[test]
    fn keeps_the_protocol_params_over_same_named_authorization_params() {
        let mut provider = acme(token_only()).with_pkce(true);
        for (name, value) in [
            ("state", "attacker-state"),
            ("redirect_uri", "https://attacker.example/callback"),
            ("client_id", "attacker-client"),
            ("response_type", "token"),
            ("scope", "admin"),
            ("audience", "https://api.acme.example"),
        ] {
            provider = provider.with_authorization_param(name, value);
        }
        let verifier = "verifier-verifier-verifier-verifier-verifier";
        let scopes = vec!["profile".to_owned()];
        let url = block_on(
            provider.build_authorization_url(ExternalAuthorizationUrlInput {
                redirect_uri: REDIRECT_URI,
                state: "flow-state",
                code_verifier: Some(verifier),
                nonce: None,
                scopes: &scopes,
                prompt: None,
            }),
        )
        .unwrap();
        assert_eq!(param(&url, "state"), ["flow-state"]);
        assert_eq!(
            one(&url, "code_challenge"),
            Some(generate_code_challenge(verifier))
        );
        assert_eq!(one(&url, "code_challenge_method").as_deref(), Some("S256"));
        assert_eq!(one(&url, "redirect_uri").as_deref(), Some(REDIRECT_URI));
        assert_eq!(one(&url, "client_id").as_deref(), Some("acme-client-id"));
        assert_eq!(one(&url, "response_type").as_deref(), Some("code"));
        assert_eq!(one(&url, "scope").as_deref(), Some("profile"));
        assert_eq!(
            one(&url, "audience").as_deref(),
            Some("https://api.acme.example")
        );
    }

    fn build(provider: &OAuth2Provider) -> Result<String, ExternalAuthError> {
        block_on(
            provider.build_authorization_url(ExternalAuthorizationUrlInput {
                redirect_uri: REDIRECT_URI,
                state: "s",
                code_verifier: None,
                nonce: None,
                scopes: &[],
                prompt: None,
            }),
        )
    }

    #[test]
    fn refuses_a_reserved_authorization_param() {
        for name in [
            "client_secret",
            "code_verifier",
            "access_token",
            "code_challenge",
            "code_challenge_method",
            "nonce",
        ] {
            let provider = acme(token_only()).with_authorization_param(name, "value");
            let error = build(&provider).unwrap_err();
            assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
            assert!(
                error.message().contains(&format!("\"{name}\"")),
                "{}",
                error.message()
            );
        }
    }

    #[test]
    fn refuses_a_reserved_param_in_the_authorization_endpoint_query() {
        let provider = OAuth2Provider::new(
            "acme",
            "Acme",
            OAuth2Endpoints::new(
                format!("{ISSUER}/oauth/authorize?client_secret=leaked"),
                format!("{ISSUER}/oauth/token"),
            ),
            "acme-client-id",
            "acme-client-secret",
            by_user_id(),
            token_only(),
        );
        let error = build(&provider).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
        assert!(!error.message().contains("leaked"));
    }

    #[test]
    fn compares_reserved_names_exactly() {
        let provider = acme(token_only())
            .with_authorization_param("Client_Secret", "kept")
            .with_authorization_param("NONCE", "kept");
        let url = build(&provider).unwrap();
        assert_eq!(one(&url, "Client_Secret").as_deref(), Some("kept"));
        assert_eq!(one(&url, "NONCE").as_deref(), Some("kept"));
        assert_eq!(one(&url, "client_secret"), None);
    }

    fn with_endpoints(endpoints: OAuth2Endpoints) -> OAuth2Provider {
        OAuth2Provider::new(
            "acme",
            "Acme",
            endpoints,
            "acme-client-id",
            "acme-client-secret",
            by_user_id(),
            token_only(),
        )
    }

    #[test]
    fn refuses_endpoints_that_are_not_https_or_exact_loopback() {
        let authorize = format!("{ISSUER}/oauth/authorize");
        let token = format!("{ISSUER}/oauth/token");
        for provider in [
            with_endpoints(OAuth2Endpoints::new(
                "http://acme.example/authorize",
                &token,
            )),
            with_endpoints(OAuth2Endpoints::new(
                &authorize,
                "http://acme.example/token",
            )),
            with_endpoints(
                OAuth2Endpoints::new(&authorize, &token).with_user_info("http://acme.example/me"),
            ),
            with_endpoints(OAuth2Endpoints::new(
                &authorize,
                "http://localhost.acme.example/t",
            )),
            with_endpoints(OAuth2Endpoints::new(&authorize, "http://127.1/token")),
            with_endpoints(OAuth2Endpoints::new(
                &authorize,
                "https://u:p@acme.example/token",
            )),
            with_endpoints(OAuth2Endpoints::new(
                &authorize,
                "https://acme.example/token#f",
            )),
            acme(token_only()).with_issuer("http://acme.example", false),
        ] {
            let error = build(&provider).unwrap_err();
            assert_eq!(
                error.code(),
                ExternalAuthErrorCode::Configuration,
                "{provider:?}"
            );
        }
    }

    #[test]
    fn allows_plain_http_on_the_exact_loopback_hosts() {
        let provider = with_endpoints(
            OAuth2Endpoints::new(
                "http://localhost:8080/authorize",
                "http://127.0.0.1:8080/token",
            )
            .with_user_info("http://[::1]:8080/me"),
        )
        .with_issuer("http://LOCALHOST:8080", false);
        build(&provider).unwrap();
    }

    #[test]
    fn joins_scopes_with_the_configured_separator_and_sends_a_prompt() {
        let provider = acme(token_only()).with_scope_separator(",");
        let scopes = vec!["a".to_owned(), "b".to_owned()];
        let url = block_on(
            provider.build_authorization_url(ExternalAuthorizationUrlInput {
                redirect_uri: REDIRECT_URI,
                state: "s",
                code_verifier: None,
                nonce: None,
                scopes: &scopes,
                prompt: Some("consent"),
            }),
        )
        .unwrap();
        assert_eq!(one(&url, "scope").as_deref(), Some("a,b"));
        assert_eq!(one(&url, "prompt").as_deref(), Some("consent"));
        assert_eq!(one(&url, "code_challenge"), None);
    }

    #[test]
    fn keeps_query_params_already_in_the_authorization_endpoint() {
        let provider = OAuth2Provider::new(
            "acme",
            "Acme",
            OAuth2Endpoints::new(
                format!("{ISSUER}/oauth/authorize?tenant=t1"),
                format!("{ISSUER}/oauth/token"),
            ),
            "acme-client-id",
            "acme-client-secret",
            by_user_id(),
            token_only(),
        );
        let url = block_on(
            provider.build_authorization_url(ExternalAuthorizationUrlInput {
                redirect_uri: REDIRECT_URI,
                state: "s",
                code_verifier: None,
                nonce: None,
                scopes: &[],
                prompt: None,
            }),
        )
        .unwrap();
        assert_eq!(one(&url, "tenant").as_deref(), Some("t1"));
    }
}

#[test]
fn sends_no_pkce_challenge_for_an_empty_verifier() {
    let provider = acme(token_only()).with_pkce(true);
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
    assert_eq!(one(&url, "code_challenge"), None);
}

#[test]
fn keeps_the_token_response_out_of_debug_output() {
    let http = token_only();
    let flow = ExternalAuthFlow::new(Arc::new(acme(http)));
    let (_, transient) = start(&flow);
    let profile = block_on(flow.finish(
        &format!("code=acme-code&state={}", transient.state),
        &transient,
    ))
    .unwrap();
    let rendered = format!("{profile:?}");
    assert!(!rendered.contains("acme-token"), "{rendered}");
    assert!(profile.raw.is_empty(), "{rendered}");
    let tokens = OAuth2TokenResult {
        access_token: SecretString::from("acme-token".to_owned()),
        raw: json!({ "access_token": "acme-token", "refresh_token": "rt" })
            .as_object()
            .unwrap()
            .clone(),
    };
    let rendered = format!("{tokens:?}");
    assert!(
        !rendered.contains("acme-token") && !rendered.contains("\"rt\""),
        "{rendered}"
    );
}

mod exchange {
    use super::*;

    #[test]
    fn sends_the_pkce_verifier_and_maps_the_token_response_without_a_user_info_endpoint() {
        let http = token_only();
        let flow = ExternalAuthFlow::new(Arc::new(acme(Arc::clone(&http)).with_pkce(true)));
        let (_, transient) = start(&flow);
        let profile = block_on(flow.finish(
            &format!("code=acme-code&state={}", transient.state),
            &transient,
        ))
        .unwrap();
        assert_eq!(profile.provider, "acme");
        assert_eq!(profile.subject, "acme-1");
        let sent = &http.sent()[0];
        assert_eq!(
            sent.form("code_verifier").as_deref(),
            transient
                .code_verifier
                .as_ref()
                .map(udibo_oauth2::secret::SecretString::expose_secret)
        );
        assert_eq!(
            sent.form("client_secret").as_deref(),
            Some("acme-client-secret")
        );
    }

    #[test]
    fn refuses_a_profile_without_a_subject() {
        let http = FakeHttp::new(|_| reply_json(200, &json!({ "access_token": "at" })));
        let flow = ExternalAuthFlow::new(Arc::new(acme(http)));
        let (_, transient) = start(&flow);
        let error = block_on(flow.finish(&format!("code=c&state={}", transient.state), &transient))
            .unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("stable subject id"));
    }

    #[test]
    fn refuses_user_info_that_is_not_a_json_object() {
        for (body, expected) in [("[1,2]", "not an object"), ("nope", "not valid JSON")] {
            let http = FakeHttp::new(move |sent| match sent.path().as_str() {
                "/oauth/token" => reply_json(200, &json!({ "access_token": "at" })),
                "/me" => respond(200, Some("application/json"), body),
                _ => not_found(),
            });
            let provider = OAuth2Provider::new(
                "acme",
                "Acme",
                OAuth2Endpoints::new(
                    format!("{ISSUER}/oauth/authorize"),
                    format!("{ISSUER}/oauth/token"),
                )
                .with_user_info(format!("{ISSUER}/me")),
                "id",
                "secret",
                by_user_id(),
                http,
            );
            let flow = ExternalAuthFlow::new(Arc::new(provider));
            let (_, transient) = start(&flow);
            let error =
                block_on(flow.finish(&format!("code=c&state={}", transient.state), &transient))
                    .unwrap_err();
            assert!(error.message().contains(expected), "{}", error.message());
        }
    }
}

mod issuer {
    use super::*;

    fn finish(
        provider: OAuth2Provider,
        iss: Option<&str>,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        let flow = ExternalAuthFlow::new(Arc::new(provider));
        let (_, transient) = start(&flow);
        let mut callback = format!("code=acme-code&state={}", transient.state);
        if let Some(iss) = iss {
            callback.push_str("&iss=");
            callback.extend(url::form_urlencoded::byte_serialize(iss.as_bytes()));
        }
        block_on(flow.finish(&callback, &transient))
    }

    #[test]
    fn refuses_an_iss_other_than_the_configured_issuer_before_redeeming_the_code() {
        let http = token_only();
        let error = finish(
            acme(Arc::clone(&http)).with_issuer(ISSUER, false),
            Some("https://evil.example"),
        )
        .unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
        assert!(error.message().contains("[acme]"));
        assert_eq!(http.sent().len(), 0);
    }

    #[test]
    fn accepts_an_iss_equal_to_the_configured_issuer() {
        let http = token_only();
        let profile = finish(
            acme(Arc::clone(&http)).with_issuer(ISSUER, false),
            Some(ISSUER),
        )
        .unwrap();
        assert_eq!(profile.subject, "acme-1");
        assert_eq!(http.sent().len(), 1);
    }

    #[test]
    fn accepts_a_missing_iss_unless_the_provider_is_configured_as_sending_it() {
        let profile = finish(acme(token_only()).with_issuer(ISSUER, false), None).unwrap();
        assert_eq!(profile.subject, "acme-1");
    }

    #[test]
    fn refuses_a_missing_iss_when_the_provider_sends_it() {
        let http = token_only();
        let error = finish(acme(Arc::clone(&http)).with_issuer(ISSUER, true), None).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
        assert!(error.message().contains("missing `iss`"));
        assert_eq!(http.sent().len(), 0);
    }

    #[test]
    fn refuses_an_iss_without_a_configured_issuer_without_echoing_it() {
        let http = token_only();
        let error = finish(acme(Arc::clone(&http)), Some("https://anything.example")).unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
        assert!(!error.message().contains("anything.example"));
        assert!(error.message().contains("with_issuer"));
        assert_eq!(http.sent().len(), 0);
    }
}

mod discord {
    use super::*;

    const CLIENT_ID: &str = "discord-client-id";
    const CLIENT_SECRET: &str = "discord-client-secret";
    const REDIRECT_URI: &str = "https://app.example/auth/social/discord/callback";

    fn discord_user() -> Value {
        json!({
            "id": "80351110224678912",
            "username": "nelly",
            "global_name": "Nelly",
            "avatar": "8342729096ea3675442027381ff50dfe",
            "email": "nelly@example.com",
            "verified": true,
        })
    }

    #[derive(Default)]
    struct Stub {
        token_response: Option<Value>,
        token_status: Option<u16>,
        user: Option<Value>,
        user_status: Option<u16>,
    }

    fn stub(options: Stub) -> Arc<FakeHttp> {
        FakeHttp::new(move |sent| match sent.url.as_str() {
            "https://discord.com/api/oauth2/token" => match options.token_status {
                Some(status) => respond(status, None, "bad"),
                None => reply_json(
                    200,
                    options.token_response.as_ref().unwrap_or(
                        &json!({ "access_token": "discord-token", "token_type": "Bearer" }),
                    ),
                ),
            },
            "https://discord.com/api/users/@me" => match options.user_status {
                Some(status) => respond(status, None, "nope"),
                None => reply_json(200, options.user.as_ref().unwrap_or(&discord_user())),
            },
            other => panic!("unexpected request: {} {other}", sent.method),
        })
    }

    fn sign_in(http: &Arc<FakeHttp>) -> Result<ExternalProfile, ExternalAuthError> {
        let flow = ExternalAuthFlow::new(Arc::new(discord_provider(
            CLIENT_ID,
            CLIENT_SECRET,
            Arc::clone(http) as Arc<dyn HttpClient>,
        )));
        let started = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
        let url = &started.url;
        let parsed = url::Url::parse(url).unwrap();
        assert_eq!(
            format!("{}{}", parsed.origin().ascii_serialization(), parsed.path()),
            "https://discord.com/oauth2/authorize"
        );
        assert_eq!(one(url, "response_type").as_deref(), Some("code"));
        assert_eq!(one(url, "client_id").as_deref(), Some(CLIENT_ID));
        assert_eq!(one(url, "redirect_uri").as_deref(), Some(REDIRECT_URI));
        assert_eq!(one(url, "scope").as_deref(), Some("identify email"));
        assert_eq!(
            one(url, "state").as_deref(),
            Some(started.transient.state.as_str())
        );
        assert_eq!(one(url, "code_challenge"), None);
        assert_eq!(started.transient.code_verifier, None);
        assert_eq!(started.transient.nonce, None);
        block_on(flow.finish(
            &format!("code=discord-code&state={}", started.transient.state),
            &started.transient,
        ))
    }

    #[test]
    fn gives_no_picture_for_an_avatar_that_is_not_a_hex_image_hash() {
        for avatar in ["../../evil", "A1B2", "a_", "abc?x=1"] {
            let mut user = discord_user();
            user["avatar"] = json!(avatar);
            let http = stub(Stub {
                user: Some(user),
                ..Stub::default()
            });
            assert_eq!(sign_in(&http).unwrap().picture, None, "{avatar}");
        }
    }

    #[test]
    fn builds_the_profile_from_users_me_and_exchanges_via_client_secret_post() {
        let http = stub(Stub::default());
        let profile = sign_in(&http).unwrap();
        assert_eq!(profile.provider, "discord");
        assert_eq!(profile.subject, "80351110224678912");
        assert_eq!(profile.email.as_deref(), Some("nelly@example.com"));
        assert!(profile.email_verified);
        assert_eq!(profile.name.as_deref(), Some("Nelly"));
        assert_eq!(
            profile.picture.as_deref(),
            Some(
                "https://cdn.discordapp.com/avatars/80351110224678912/\
                 8342729096ea3675442027381ff50dfe.png"
            )
        );
        assert_eq!(profile.raw["username"], "nelly");
        let sent = http.sent();
        let token = &sent[0];
        assert_eq!(
            token.form("grant_type").as_deref(),
            Some("authorization_code")
        );
        assert_eq!(token.form("client_id").as_deref(), Some(CLIENT_ID));
        assert_eq!(token.form("client_secret").as_deref(), Some(CLIENT_SECRET));
        assert_eq!(token.form("code").as_deref(), Some("discord-code"));
        assert_eq!(token.form("redirect_uri").as_deref(), Some(REDIRECT_URI));
        assert_eq!(
            sent[1].header("authorization").as_deref(),
            Some("Bearer discord-token")
        );
    }

    #[test]
    fn falls_back_to_the_username_when_global_name_is_absent() {
        let mut user = discord_user();
        user.as_object_mut().unwrap().remove("global_name");
        let profile = sign_in(&stub(Stub {
            user: Some(user),
            ..Stub::default()
        }))
        .unwrap();
        assert_eq!(profile.name.as_deref(), Some("nelly"));
    }

    #[test]
    fn reports_email_verified_false_when_discord_has_not_verified_the_email() {
        let mut user = discord_user();
        user["verified"] = json!(false);
        let profile = sign_in(&stub(Stub {
            user: Some(user),
            ..Stub::default()
        }))
        .unwrap();
        assert_eq!(profile.email.as_deref(), Some("nelly@example.com"));
        assert!(!profile.email_verified);
    }

    #[test]
    fn uses_an_animated_avatars_gif_extension() {
        let mut user = discord_user();
        user["avatar"] = json!("a_1234567890");
        let profile = sign_in(&stub(Stub {
            user: Some(user),
            ..Stub::default()
        }))
        .unwrap();
        assert!(profile.picture.unwrap().ends_with(".gif"));
    }

    #[test]
    fn surfaces_a_token_endpoint_failure_diagnosably() {
        let error = sign_in(&stub(Stub {
            token_status: Some(401),
            ..Stub::default()
        }))
        .unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("[discord]"));
        assert!(error.message().contains("401"));
    }

    #[test]
    fn surfaces_a_missing_access_token_diagnosably() {
        let error = sign_in(&stub(Stub {
            token_response: Some(json!({ "error": "invalid_grant" })),
            ..Stub::default()
        }))
        .unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("invalid_grant"));
    }

    #[test]
    fn surfaces_a_profile_endpoint_failure_diagnosably() {
        let error = sign_in(&stub(Stub {
            user_status: Some(403),
            ..Stub::default()
        }))
        .unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("[discord]"));
        assert!(error.message().contains("403"));
    }

    #[test]
    fn wraps_a_network_failure_instead_of_leaking_it() {
        let http =
            FakeHttp::new(|_| Err(HttpError::transport(std::io::Error::other("network down"))));
        let flow =
            ExternalAuthFlow::new(Arc::new(discord_provider(CLIENT_ID, CLIENT_SECRET, http)));
        let started = block_on(flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
        let error = block_on(flow.finish(
            &format!("code=discord-code&state={}", started.transient.state),
            &started.transient,
        ))
        .unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::ProviderError);
        assert!(error.message().contains("[discord]"));
        assert!(error.message().contains("network down"));
    }
}

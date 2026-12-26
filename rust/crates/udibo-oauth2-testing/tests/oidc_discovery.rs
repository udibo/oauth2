//! OpenID Connect discovery: the metadata fields `spec/metadata.yaml` lists,
//! the OpenID configuration document and the JWKS endpoint.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::sync::Arc;

use bytes::Bytes;
use futures_executor::block_on;
use http::StatusCode;
use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use serde_json::{Value, json};
use udibo_oauth2::authorization::grants::AuthorizationCodeGrant;
use udibo_oauth2::authorization::signing_keys::{
    Jwks, SigningKey, SigningKeyProvider, StaticSigningKeyProvider,
};
use udibo_oauth2::authorization::{
    AuthorizationServer, AuthorizationServerBuilder, EndSession, EndSessionRequest,
    EndSessionResult,
};
use udibo_oauth2::dpop::{DpopOptions, MemoryDpopReplayStore};
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::{Client, SigningAlgorithm, User};
use udibo_oauth2::pkce::ChallengeMethods;
use udibo_oauth2::services::{StaticResolver, async_trait};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::MemoryContext;

const ISSUER: &str = "https://auth.example.com";

#[derive(Clone, Debug)]
struct TestClient;

impl Client for TestClient {
    fn id(&self) -> &str {
        "app"
    }
}

#[derive(Clone, Debug)]
struct TestUser;

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed("user-1")
    }
}

#[derive(Clone, Debug)]
struct SignOut;

#[async_trait]
impl EndSession<App> for SignOut {
    async fn end_session(
        &self,
        _request: &EndSessionRequest<'_, App>,
    ) -> Result<EndSessionResult, ServiceError> {
        Ok(EndSessionResult::new())
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
}

type Resolver = StaticResolver<MemoryContext<App>>;
type Server = AuthorizationServer<App, Resolver>;
type Builder = AuthorizationServerBuilder<App, Resolver>;

fn keys() -> Arc<StaticSigningKeyProvider> {
    Arc::new(
        StaticSigningKeyProvider::new([
            SigningKey::generate(SigningAlgorithm::Es256).unwrap(),
            SigningKey::generate(SigningAlgorithm::MlDsa44).unwrap(),
        ])
        .unwrap(),
    )
}

fn builder(context: MemoryContext<App>) -> Builder {
    AuthorizationServer::builder(StaticResolver::new(context))
}

fn server(configure: impl FnOnce(Builder) -> Builder) -> Server {
    configure(builder(MemoryContext::new(Some(ISSUER))))
        .build()
        .unwrap()
}

fn get(path: &str) -> Request {
    http::Request::builder()
        .uri(format!("{ISSUER}{path}"))
        .body(Bytes::new())
        .unwrap()
}

fn json_body(response: &Response) -> Value {
    serde_json::from_slice(response.body()).unwrap()
}

fn metadata(server: &Server) -> Value {
    let response =
        block_on(server.handle_metadata_request(&get("/.well-known/oauth-authorization-server")));
    assert_eq!(response.status(), StatusCode::OK);
    json_body(&response)
}

fn error_of(error: &OAuth2Error) -> (ErrorCode, Option<&str>) {
    (error.code(), error.description())
}

mod spec_fields {
    use super::*;

    struct Field {
        name: String,
        when: Vec<String>,
        value: Option<String>,
    }

    fn fields() -> Vec<Field> {
        let path = format!("{}/../../../spec/metadata.yaml", env!("CARGO_MANIFEST_DIR"));
        let text = std::fs::read_to_string(path).unwrap();
        let section = text.split("\nfields:\n").nth(1).unwrap();
        let mut fields: Vec<Field> = Vec::new();
        for line in section.lines() {
            if let Some(name) = line.strip_prefix("  - name: ") {
                fields.push(Field {
                    name: name.trim().to_owned(),
                    when: Vec::new(),
                    value: None,
                });
            } else if let Some(when) = line.strip_prefix("    when: ") {
                fields.last_mut().unwrap().when = when
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .split(',')
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
                    .collect();
            } else if let Some(value) = line.strip_prefix("    value: ") {
                fields.last_mut().unwrap().value = Some(value.trim().to_owned());
            }
        }
        fields
    }

    const TOGGLES: &[&str] = &[
        "authorization_code_grant",
        "no_challenge_methods",
        "device_authorization",
        "scopes_supported",
        "claims_supported",
        "dpop",
        "signing_keys",
        "acr_values",
        "end_session",
    ];

    fn configured(on: &[&str]) -> Server {
        let has = |name: &str| on.contains(&name);
        let mut context = MemoryContext::<App>::new(Some(ISSUER));
        if has("device_authorization") {
            context.endpoints.device_authorization = Some(format!("{ISSUER}/device"));
        }
        let mut builder = builder(context);
        if has("authorization_code_grant") {
            let mut grant = AuthorizationCodeGrant::new();
            if has("no_challenge_methods") {
                grant = grant
                    .with_challenge_methods(ChallengeMethods::empty())
                    .with_require_pkce(false);
            }
            builder = builder.authorization_code(grant);
        }
        if has("scopes_supported") {
            builder = builder.scopes_supported(vec!["openid".to_owned()]);
        }
        if has("claims_supported") {
            builder = builder.claims_supported(vec!["sub".to_owned()]);
        }
        if has("dpop") {
            builder = builder.dpop(DpopOptions::new(MemoryDpopReplayStore::new()));
        }
        if has("signing_keys") {
            builder = builder.signing_keys(keys());
        }
        if has("acr_values") {
            builder = builder.acr_values_supported(vec!["urn:example:mfa".to_owned()]);
        }
        if has("end_session") {
            builder = builder.end_session(SignOut);
        }
        builder.build().unwrap()
    }

    fn holds(condition: &str, on: &[&str]) -> bool {
        let has = |name: &str| on.contains(&name);
        match condition {
            "challenge_methods" => has("authorization_code_grant") && !has("no_challenge_methods"),
            other => {
                assert!(TOGGLES.contains(&other), "no toggle for {other}");
                has(other)
            }
        }
    }

    #[test]
    fn advertises_each_field_exactly_when_its_conditions_hold() {
        let fields = fields();
        assert_eq!(
            fields.len(),
            23,
            "spec/metadata.yaml changed its field list"
        );
        for mask in 0..(1_u32 << TOGGLES.len()) {
            let on: Vec<&str> = TOGGLES
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, &name)| name)
                .collect();
            let document = metadata(&configured(&on));
            for field in &fields {
                // This fixture only registers the authorization code grant.
                let expected = field.when.iter().all(|condition| holds(condition, &on))
                    && (field.name != "grant_types_supported"
                        || on.contains(&"authorization_code_grant"));
                assert_eq!(
                    document.get(&field.name).is_some(),
                    expected,
                    "{} with {on:?}",
                    field.name
                );
                if let (Some(value), Some(actual)) = (&field.value, document.get(&field.name)) {
                    let value: Value = serde_json::from_str(
                        &value
                            .replace("[", "[\"")
                            .replace("]", "\"]")
                            .replace(", ", "\", \""),
                    )
                    .unwrap_or_else(|_| serde_json::from_str(value).unwrap());
                    assert_eq!(actual, &value, "{}", field.name);
                }
            }
            let documented: Vec<&str> = fields.iter().map(|field| field.name.as_str()).collect();
            for name in document.as_object().unwrap().keys() {
                assert!(
                    documented.contains(&name.as_str()),
                    "{name} is not in the spec"
                );
            }
        }
    }
}

mod metadata_fields {
    use super::*;

    #[test]
    fn advertises_the_code_grants_challenge_methods_prompt_values_and_refusals() {
        let server = server(|builder| builder.authorization_code(AuthorizationCodeGrant::new()));
        let document = metadata(&server);
        assert_eq!(
            document["code_challenge_methods_supported"],
            json!(["S256"])
        );
        assert_eq!(document["response_types_supported"], json!(["code"]));
        assert_eq!(
            document["authorization_response_iss_parameter_supported"],
            json!(true)
        );
        assert_eq!(
            document["prompt_values_supported"],
            json!(["none", "login", "consent"])
        );
        assert_eq!(document["request_parameter_supported"], json!(false));
        assert_eq!(document["request_uri_parameter_supported"], json!(false));
    }

    #[test]
    fn lists_challenge_methods_in_the_order_they_were_allowed() {
        struct Plain;
        impl udibo_oauth2::pkce::ChallengeMethod for Plain {
            fn challenge(&self, verifier: &str) -> String {
                verifier.to_owned()
            }
        }
        let mut methods = ChallengeMethods::empty();
        methods.insert("plain", Plain);
        methods.insert("S256", udibo_oauth2::pkce::S256);
        let server = server(|builder| {
            builder
                .authorization_code(AuthorizationCodeGrant::new().with_challenge_methods(methods))
        });
        assert_eq!(
            metadata(&server)["code_challenge_methods_supported"],
            json!(["plain", "S256"])
        );
    }

    #[test]
    fn advertises_configured_prompt_values_de_duplicated() {
        let server = server(|builder| {
            builder
                .authorization_code(AuthorizationCodeGrant::new())
                .prompt_values_supported(vec![
                    "none".to_owned(),
                    "login".to_owned(),
                    "none".to_owned(),
                    "create".to_owned(),
                ])
        });
        assert_eq!(
            metadata(&server)["prompt_values_supported"],
            json!(["none", "login", "create"])
        );
    }

    #[test]
    fn refuses_a_supported_value_that_is_empty_or_holds_a_space_or_non_ascii() {
        for bad in ["", "two words", "café", "tab\there"] {
            let error = builder(MemoryContext::new(Some(ISSUER)))
                .prompt_values_supported(vec![bad.to_owned()])
                .build()
                .unwrap_err();
            assert_eq!(
                error_of(&error),
                (
                    ErrorCode::Server,
                    Some(
                        "prompt_values_supported entries must be non-empty strings of visible ASCII without spaces"
                    )
                ),
                "{bad:?}"
            );
            let error = builder(MemoryContext::new(Some(ISSUER)))
                .acr_values_supported(vec![bad.to_owned()])
                .build()
                .unwrap_err();
            assert!(
                error
                    .description()
                    .unwrap()
                    .starts_with("acr_values_supported entries")
            );
        }
    }

    #[test]
    fn advertises_the_openid_connect_fields_with_signing_keys() {
        let server = server(|builder| {
            builder
                .authorization_code(AuthorizationCodeGrant::new())
                .signing_keys(keys())
                .acr_values_supported(vec![
                    "urn:example:mfa".to_owned(),
                    "urn:example:pwd".to_owned(),
                ])
        });
        let document = metadata(&server);
        assert_eq!(document["jwks_uri"], format!("{ISSUER}/jwks"));
        assert_eq!(document["userinfo_endpoint"], format!("{ISSUER}/userinfo"));
        assert!(document.get("end_session_endpoint").is_none());
        assert_eq!(
            document["id_token_signing_alg_values_supported"],
            json!(["ES256", "ML-DSA-44"])
        );
        assert_eq!(document["subject_types_supported"], json!(["public"]));
        assert_eq!(
            document["acr_values_supported"],
            json!(["urn:example:mfa", "urn:example:pwd"])
        );
        assert!(server.is_oidc_enabled());
    }

    #[test]
    fn leaves_out_an_empty_acr_list_and_the_acr_list_without_the_code_grant() {
        let empty = server(|builder| {
            builder
                .authorization_code(AuthorizationCodeGrant::new())
                .signing_keys(keys())
                .acr_values_supported(Vec::new())
        });
        assert!(metadata(&empty).get("acr_values_supported").is_none());
        let no_code = server(|builder| {
            builder
                .signing_keys(keys())
                .acr_values_supported(vec!["urn:example:mfa".to_owned()])
        });
        assert!(metadata(&no_code).get("acr_values_supported").is_none());
    }

    #[test]
    fn uses_the_contexts_jwks_and_userinfo_urls() {
        let mut context = MemoryContext::<App>::new(Some(ISSUER));
        context.endpoints.jwks = Some("https://keys.example.com/jwks.json".to_owned());
        context.endpoints.userinfo = Some(String::new());
        let server = builder(context).signing_keys(keys()).build().unwrap();
        let document = metadata(&server);
        assert_eq!(document["jwks_uri"], "https://keys.example.com/jwks.json");
        assert!(document.get("userinfo_endpoint").is_none());
    }
}

mod openid_configuration {
    use super::*;

    fn configuration(server: &Server) -> Response {
        block_on(server.handle_oidc_metadata_request(&get("/.well-known/openid-configuration")))
    }

    #[test]
    fn serves_the_metadata_document_with_signing_keys() {
        let server = server(|builder| {
            builder
                .signing_keys(keys())
                .discovery_cache_control("public, max-age=60")
        });
        let response = configuration(&server);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL], "public, max-age=60");
        assert_eq!(json_body(&response), metadata(&server));
    }

    #[test]
    fn answers_404_not_found_without_signing_keys() {
        let server = server(|builder| builder);
        let response = configuration(&server);
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(json_body(&response)["error"], "not_found");
        let error = block_on(
            server.try_handle_oidc_metadata_request(&get("/.well-known/openid-configuration")),
        )
        .unwrap_err();
        assert_eq!(
            error_of(&error),
            (ErrorCode::NotFound, Some("OIDC issuance is not enabled"))
        );
        assert!(!server.is_oidc_enabled() && server.signing_keys().is_none());
    }

    #[test]
    fn refuses_require_oidc_without_signing_keys() {
        let error = builder(MemoryContext::new(Some(ISSUER)))
            .require_oidc()
            .build()
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
        assert!(
            error
                .description()
                .unwrap()
                .starts_with("require_oidc is set but no signing keys were configured")
        );
        builder(MemoryContext::new(Some(ISSUER)))
            .require_oidc()
            .signing_keys(keys())
            .build()
            .unwrap();
    }
}

mod jwks {
    use super::*;

    #[test]
    fn serves_the_public_keys_cacheable_for_five_minutes() {
        let keys = keys();
        let server = server(|builder| builder.signing_keys(keys.clone()));
        let response = block_on(server.handle_jwks_request(&get("/jwks")));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL], "public, max-age=300");
        assert_eq!(
            response.headers()[CONTENT_TYPE],
            "application/json;charset=UTF-8"
        );
        let expected = block_on(keys.public_jwks()).unwrap();
        assert_eq!(
            json_body(&response),
            serde_json::to_value(expected).unwrap()
        );
        for key in json_body(&response)["keys"].as_array().unwrap() {
            assert!(key.get("d").is_none() && key.get("priv").is_none());
        }
    }

    #[test]
    fn answers_404_not_found_without_signing_keys() {
        let server = server(|builder| builder);
        let response = block_on(server.handle_jwks_request(&get("/jwks")));
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(json_body(&response)["error"], "not_found");
    }

    struct Failing;

    #[async_trait]
    impl SigningKeyProvider for Failing {
        async fn signing_key(
            &self,
            _alg: Option<SigningAlgorithm>,
        ) -> Result<SigningKey, ServiceError> {
            Err(std::io::Error::other("vault down").into())
        }

        async fn public_jwks(&self) -> Result<Jwks, ServiceError> {
            Err(std::io::Error::other("vault down").into())
        }
    }

    #[test]
    fn answers_a_provider_failure_as_a_server_error() {
        let server = server(|builder| builder.signing_keys(Arc::new(Failing)));
        let error = block_on(server.try_handle_jwks_request(&get("/jwks"))).unwrap_err();
        assert_eq!(
            error_of(&error),
            (ErrorCode::Server, Some("unexpected error"))
        );
        let response = block_on(server.handle_jwks_request(&get("/jwks")));
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!format!("{response:?}").contains("vault down"));
        assert!(!String::from_utf8_lossy(response.body()).contains("vault down"));
    }
}

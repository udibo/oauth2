//! `ExternalAuthFlow` with `OidcProvider` against an embedded
//! `AuthorizationServer`: the full start, authorize and finish round trip of
//! `typescript/src/identity/external/flow.test.ts`. The callback-only cases
//! of that file are unit tests of the flow in `udibo-oauth2-identity`.
#![cfg(feature = "identity")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers fail by panicking"
)]

use std::borrow::Cow;
use std::sync::Arc;

use bytes::Bytes;
use futures_executor::block_on;
use http::StatusCode;
use http::header::LOCATION;
use serde_json::{Map, Value, json};
use udibo_oauth2::authorization::grants::AuthorizationCodeGrant;
use udibo_oauth2::authorization::signing_keys::{SigningKey, StaticSigningKeyProvider, UserClaims};
use udibo_oauth2::authorization::{
    AuthenticateUser, Authenticated, Authentication, AuthorizationServer, AuthorizeAuthentication,
};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{AuthenticationContext, Client, SigningAlgorithm, User};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{StaticResolver, async_trait};
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};
use udibo_oauth2::{OAuth2Types, Request};
use udibo_oauth2_identity::external::{
    ExternalAuthErrorCode, ExternalAuthFlow, ExternalAuthStart, ExternalAuthTransient,
    OidcProvider, OidcProviderOptions,
};
use udibo_oauth2_testing::MemoryContext;
use url::Url;

const ISSUER: &str = "https://idp.example";
const REDIRECT_URI: &str = "https://app.example/cb";

#[derive(Clone, Debug)]
struct TestClient {
    grants: Vec<GrantType>,
    redirect_uris: Vec<String>,
}

impl Client for TestClient {
    fn id(&self) -> &str {
        "web-app"
    }

    fn grants(&self) -> &[GrantType] {
        &self.grants
    }

    fn redirect_uris(&self) -> &[String] {
        &self.redirect_uris
    }
}

#[derive(Clone, Debug)]
struct TestUser;

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed("user-1")
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed("ada"))
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
    type Scope = BasicScope;
}

type Context = Arc<MemoryContext<App>>;
type Server = AuthorizationServer<App, StaticResolver<MemoryContext<App>>>;

fn user_claims() -> Map<String, Value> {
    json!({
        "email": "ada@idp.example",
        "email_verified": true,
        "name": "Ada Lovelace",
        "given_name": "Ada",
        "family_name": "Lovelace",
        "picture": "https://img.example/ada.png",
    })
    .as_object()
    .unwrap()
    .clone()
}

struct Claims;

#[async_trait]
impl UserClaims<App> for Claims {
    async fn user_claims(
        &self,
        _user: &TestUser,
        _scope: Option<&BasicScope>,
        _client: &TestClient,
        _authentication_context: Option<&AuthenticationContext>,
    ) -> Result<Map<String, Value>, ServiceError> {
        Ok(user_claims())
    }
}

struct SignedIn;

#[async_trait]
impl AuthenticateUser<App, Context> for SignedIn {
    async fn authenticate(
        &self,
        _request: &Request,
        _context: &Context,
        _authentication: &AuthorizeAuthentication<'_, App>,
    ) -> Result<Authentication<App>, ServiceError> {
        Ok(Authentication::Authenticated(Authenticated::new(TestUser)))
    }
}

/// Sends each request to the embedded server's endpoint for its path.
struct Embedded(Arc<Server>);

#[async_trait]
impl HttpClient for Embedded {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        _limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let server = &self.0;
        let path = request.uri().path().to_owned();
        Ok(match path.as_str() {
            "/.well-known/oauth-authorization-server" => {
                server.handle_metadata_request(&request).await
            }
            "/.well-known/openid-configuration" => {
                server.handle_oidc_metadata_request(&request).await
            }
            _ if path.ends_with("/token") => server.handle_token_request(&request).await,
            _ if path.contains("jwks") => server.handle_jwks_request(&request).await,
            _ if path.contains("userinfo") => server.handle_userinfo_request(&request).await,
            _ => {
                let mut response = http::Response::new(Bytes::from_static(b"Not Found"));
                *response.status_mut() = StatusCode::NOT_FOUND;
                response
            }
        })
    }
}

struct Harness {
    server: Arc<Server>,
    flow: ExternalAuthFlow,
}

fn harness() -> Harness {
    let memory = MemoryContext::<App>::new(Some(ISSUER));
    memory.users.add(TestUser, "password").unwrap();
    memory
        .clients
        .add(
            TestClient {
                grants: vec![GrantType::AuthorizationCode],
                redirect_uris: vec![REDIRECT_URI.to_owned()],
            },
            Some("web-secret"),
            None,
        )
        .unwrap();
    let server = Arc::new(
        AuthorizationServer::builder(StaticResolver::new(memory))
            .authorization_code(AuthorizationCodeGrant::new())
            .scopes_supported(vec![
                "openid".to_owned(),
                "email".to_owned(),
                "profile".to_owned(),
            ])
            .signing_keys(Arc::new(
                StaticSigningKeyProvider::new([
                    SigningKey::generate(SigningAlgorithm::Es256).unwrap()
                ])
                .unwrap(),
            ))
            .user_claims(Claims)
            .build()
            .unwrap(),
    );
    let provider = OidcProvider::new(
        ISSUER,
        "web-app",
        Arc::new(Embedded(Arc::clone(&server))),
        OidcProviderOptions::new()
            .with_id("test-idp")
            .with_display_name("Test IdP")
            .with_client_secret("web-secret"),
    )
    .unwrap();
    Harness {
        server,
        flow: ExternalAuthFlow::new(Arc::new(provider)),
    }
}

fn param(url: &Url, name: &str) -> Option<String> {
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

impl Harness {
    fn start(&self) -> (Url, ExternalAuthTransient) {
        let started =
            block_on(self.flow.start(REDIRECT_URI, ExternalAuthStart::default())).unwrap();
        (Url::parse(&started.url).unwrap(), started.transient)
    }

    /// Signs the user in at the embedded server and answers its callback.
    fn authorize(&self, url: &Url) -> Url {
        let request = http::Request::builder()
            .uri(url.as_str())
            .body(Bytes::new())
            .unwrap();
        let response = block_on(
            self.server
                .handle_authorize_request(&request, &SignedIn, None),
        );
        assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
        Url::parse(response.headers()[LOCATION].to_str().unwrap()).unwrap()
    }

    fn with_query(url: &Url, edit: impl FnOnce(&mut Vec<(String, String)>)) -> String {
        let mut pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        edit(&mut pairs);
        let mut url = url.clone();
        url.query_pairs_mut().clear().extend_pairs(&pairs);
        url.to_string()
    }
}

#[test]
fn completes_start_authorize_finish_with_a_normalized_profile_and_nonce_round_trip() {
    let harness = harness();
    let (url, transient) = harness.start();
    assert_eq!(
        format!("{}{}", url.origin().ascii_serialization(), url.path()),
        format!("{ISSUER}/authorize")
    );
    assert_eq!(param(&url, "state"), Some(transient.state.clone()));
    assert_eq!(param(&url, "nonce"), transient.nonce);
    assert_eq!(
        param(&url, "scope").as_deref(),
        Some("openid email profile")
    );
    assert_eq!(
        param(&url, "code_challenge_method").as_deref(),
        Some("S256")
    );
    assert!(param(&url, "code_challenge").is_some());
    assert_eq!(transient.provider, "test-idp");
    assert_eq!(transient.redirect_uri, REDIRECT_URI);
    assert!(transient.code_verifier.is_some());
    assert!(transient.nonce.is_some());

    let callback = harness.authorize(&url);
    let profile = block_on(harness.flow.finish(callback.as_str(), &transient)).unwrap();
    let claims = user_claims();
    assert_eq!(profile.provider, "test-idp");
    assert_eq!(profile.subject, "user-1");
    assert_eq!(profile.email.as_deref(), claims["email"].as_str());
    assert!(profile.email_verified);
    assert_eq!(profile.name.as_deref(), claims["name"].as_str());
    assert_eq!(profile.given_name.as_deref(), claims["given_name"].as_str());
    assert_eq!(
        profile.family_name.as_deref(),
        claims["family_name"].as_str()
    );
    assert_eq!(profile.picture.as_deref(), claims["picture"].as_str());
    assert_eq!(profile.raw["nonce"].as_str(), transient.nonce.as_deref());
    assert_eq!(profile.raw["aud"], "web-app");
}

#[test]
fn rejects_an_id_token_whose_nonce_does_not_match_the_transient() {
    let harness = harness();
    let (url, mut transient) = harness.start();
    let callback = harness.authorize(&url);
    transient.nonce = Some("a-different-nonce".to_owned());
    let error = block_on(harness.flow.finish(callback.as_str(), &transient)).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::NonceMismatch);
}

#[test]
fn parses_a_path_relative_callback_url() {
    let harness = harness();
    let (url, transient) = harness.start();
    let callback = harness.authorize(&url);
    let relative = format!("{}?{}", callback.path(), callback.query().unwrap());
    let profile = block_on(harness.flow.finish(&relative, &transient)).unwrap();
    assert_eq!(profile.subject, "user-1");
}

#[test]
fn rejects_a_tampered_state_on_a_real_callback() {
    let harness = harness();
    let (url, transient) = harness.start();
    let callback = Harness::with_query(&harness.authorize(&url), |pairs| {
        for (key, value) in pairs.iter_mut() {
            if key == "state" {
                *value = "tampered-state".to_owned();
            }
        }
    });
    let error = block_on(harness.flow.finish(&callback, &transient)).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::StateMismatch);
    assert!(error.message().contains("[test-idp]"));
}

#[test]
fn redeems_the_embedded_servers_callback_whose_iss_names_the_issuer() {
    let harness = harness();
    let (url, transient) = harness.start();
    let callback = harness.authorize(&url);
    assert_eq!(param(&callback, "iss").as_deref(), Some(ISSUER));
    let profile = block_on(harness.flow.finish(callback.as_str(), &transient)).unwrap();
    assert_eq!(profile.subject, "user-1");
}

#[test]
fn refuses_the_embedded_servers_callback_when_its_iss_is_swapped_for_another_issuer() {
    let harness = harness();
    let (url, transient) = harness.start();
    let callback = Harness::with_query(&harness.authorize(&url), |pairs| {
        for (key, value) in pairs.iter_mut() {
            if key == "iss" {
                *value = "https://other-idp.example".to_owned();
            }
        }
    });
    let error = block_on(harness.flow.finish(&callback, &transient)).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
}

#[test]
fn refuses_the_embedded_servers_callback_when_its_iss_is_removed() {
    let harness = harness();
    let (url, transient) = harness.start();
    let callback = Harness::with_query(&harness.authorize(&url), |pairs| {
        pairs.retain(|(key, _)| key != "iss");
    });
    let error = block_on(harness.flow.finish(&callback, &transient)).unwrap_err();
    assert_eq!(error.code(), ExternalAuthErrorCode::InvalidCallback);
}

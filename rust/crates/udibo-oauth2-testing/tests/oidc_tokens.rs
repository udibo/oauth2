//! OpenID Connect issuance: ID tokens at the token endpoint and the UserInfo
//! endpoint.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_executor::block_on;
use http::StatusCode;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use http::request::Parts;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey as ProofSigningKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use udibo_oauth2::authorization::grants::RefreshTokenGrant;
use udibo_oauth2::authorization::signing_keys::{
    SigningKey, SigningKeyProvider, StaticSigningKeyProvider, UserClaims, VerifyJwtOptions,
    verify_jwt,
};
use udibo_oauth2::authorization::{
    AuthenticatedClient, AuthorizationServer, AuthorizationServerBuilder, Grant, IssuedToken,
    ServerContext, TokenBinding, TokenRequest,
};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::crypto::base64url_encode;
use udibo_oauth2::dpop::{DpopOptions, MemoryDpopReplayStore};
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{
    AuthenticationContext, Client, RefreshToken, SigningAlgorithm, Token, TokenConfirmation, User,
};
use udibo_oauth2::scope::Scope;
use udibo_oauth2::services::{Resolver, TokenReader, TokenStore, async_trait};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::MemoryContext;

const ISSUER: &str = "https://auth.example.com";
const SIGN_IN: &str = "urn:example:sign-in";
const NOW: u64 = 1_767_225_600;

#[derive(Debug)]
struct At;

impl Clock for At {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(NOW)
    }
}

#[derive(Clone, Debug)]
struct TestClient {
    id: String,
    id_alg: Option<SigningAlgorithm>,
}

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn grants(&self) -> &[GrantType] {
        static GRANTS: std::sync::OnceLock<Vec<GrantType>> = std::sync::OnceLock::new();
        GRANTS.get_or_init(|| {
            vec![
                SIGN_IN.parse::<GrantType>().unwrap(),
                GrantType::RefreshToken,
            ]
        })
    }

    fn id_token_signed_response_alg(&self) -> Option<SigningAlgorithm> {
        self.id_alg
    }
}

#[derive(Clone, Debug)]
struct TestUser;

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed("user-1")
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed("user-1"))
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
}

type Context = Arc<MemoryContext<App>>;

struct Shared(Context);

#[async_trait]
impl Resolver<App> for Shared {
    type Context = Context;

    async fn resolve(&self, _request: &Parts) -> Result<Context, ServiceError> {
        Ok(self.0.clone())
    }
}

type Server = AuthorizationServer<App, Shared>;
type Builder = AuthorizationServerBuilder<App, Shared>;

#[derive(Clone)]
struct SignIn {
    issues_id_token: bool,
    user: bool,
    refresh: bool,
    nonce: Option<&'static str>,
    event: Option<AuthenticationContext>,
    confirmation: Option<TokenConfirmation>,
    prepare: Prepare,
}

/// How [`SignIn`] calls [`TokenRequest::prepare_response`].
#[derive(Clone, Copy, Default)]
enum Prepare {
    #[default]
    Never,
    /// With the token it saves.
    Saved,
    /// With a copy carrying this nonce, then saves the token unchanged.
    OtherNonce(&'static str),
    /// With the token, then saves it narrowed to this scope, as a store that
    /// rewrites scope on save would.
    NarrowedTo(&'static str),
    /// First with a copy carrying this nonce, then with the token it saves.
    Twice(&'static str),
    /// With a token of another `OAuth2Types`.
    WrongType,
}

#[derive(Clone, Debug)]
struct OtherApp;

impl OAuth2Types for OtherApp {
    type Client = TestClient;
    type User = TestUser;
}

impl Default for SignIn {
    fn default() -> Self {
        Self {
            issues_id_token: true,
            user: true,
            refresh: false,
            nonce: None,
            event: None,
            confirmation: None,
            prepare: Prepare::Never,
        }
    }
}

#[async_trait]
impl Grant<App, Context> for SignIn {
    fn grant_type(&self) -> &GrantType {
        static GRANT_TYPE: std::sync::LazyLock<GrantType> =
            std::sync::LazyLock::new(|| SIGN_IN.parse().unwrap());
        &GRANT_TYPE
    }

    fn issues_id_token(&self) -> bool {
        self.issues_id_token
    }

    fn singleton_parameters(&self) -> &[&str] {
        &["scope"]
    }

    async fn token(
        &self,
        request: &TokenRequest<'_>,
        context: &Context,
        client: &AuthenticatedClient<App>,
        _binding: Option<&TokenBinding>,
    ) -> Result<IssuedToken<App>, OAuth2Error> {
        let mut token = Token::new(
            format!(
                "access-{}",
                request
                    .form
                    .get("scope")
                    .unwrap_or("none")
                    .replace(' ', "-")
            ),
            client.client.clone(),
        );
        token.access_token_expires_at = Some(At.now() + Duration::from_secs(600));
        token.scope = request
            .form
            .get("scope")
            .map(str::parse::<Scope>)
            .transpose()?;
        token.user = self.user.then_some(TestUser);
        token.nonce = self.nonce.map(str::to_owned);
        token.authentication_context = self.event.clone();
        token.confirmation = self.confirmation.clone();
        match self.prepare {
            Prepare::Never => {}
            Prepare::Saved => request.prepare_response(&token).await?,
            Prepare::OtherNonce(nonce) => {
                let mut other = token.clone();
                other.nonce = Some(nonce.to_owned());
                request.prepare_response(&other).await?;
            }
            Prepare::NarrowedTo(scope) => {
                request.prepare_response(&token).await?;
                token.scope = Some(scope.parse()?);
            }
            Prepare::Twice(nonce) => {
                let mut first = token.clone();
                first.nonce = Some(nonce.to_owned());
                request.prepare_response(&first).await?;
                request.prepare_response(&token).await?;
            }
            Prepare::WrongType => {
                let mut other = Token::<OtherApp>::new("other", client.client.clone());
                other.user = Some(TestUser);
                request.prepare_response(&other).await?;
            }
        }
        let store = context.token_store();
        if !self.refresh {
            return Ok(IssuedToken::Access(store.save(token).await?));
        }
        let mut refresh = RefreshToken::new(token, "refresh-1");
        refresh.family_id = Some("family-1".to_owned());
        refresh.family_created_at = Some(At.now());
        Ok(IssuedToken::WithRefresh(
            store.save_refresh_token(refresh).await?,
        ))
    }
}

fn context() -> Context {
    let context = MemoryContext::<App>::with_clock(Some(ISSUER), Arc::new(At));
    for (id, id_alg) in [
        ("app", None),
        ("quantum", Some(SigningAlgorithm::MlDsa44)),
        ("lonely", Some(SigningAlgorithm::MlDsa65)),
    ] {
        context
            .clients
            .add(
                TestClient {
                    id: id.to_owned(),
                    id_alg,
                },
                Some("secret"),
                None,
            )
            .unwrap();
    }
    context.users.add(TestUser, "password").unwrap();
    Arc::new(context)
}

fn keys() -> Arc<StaticSigningKeyProvider> {
    Arc::new(
        StaticSigningKeyProvider::new([
            SigningKey::generate(SigningAlgorithm::Es256).unwrap(),
            SigningKey::generate(SigningAlgorithm::MlDsa44).unwrap(),
        ])
        .unwrap(),
    )
}

fn builder(context: &Context, grant: SignIn) -> Builder {
    AuthorizationServer::builder(Shared(context.clone()))
        .clock(Arc::new(At))
        .grant(grant)
}

fn oidc(context: &Context, grant: SignIn, keys: &Arc<StaticSigningKeyProvider>) -> Server {
    builder(context, grant)
        .signing_keys(keys.clone())
        .build()
        .unwrap()
}

fn token_request(client: &str, form: &str) -> Request {
    http::Request::builder()
        .method("POST")
        .uri(format!("{ISSUER}/token"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(AUTHORIZATION, encode_basic_auth(client, "secret"))
        .body(Bytes::from(form.to_owned()))
        .unwrap()
}

fn sign_in(server: &Server, client: &str, scope: &str) -> Response {
    block_on(server.handle_token_request(&token_request(
        client,
        &format!("grant_type={SIGN_IN}&scope={scope}"),
    )))
}

fn json_body(response: &Response) -> Value {
    serde_json::from_slice(response.body()).unwrap()
}

fn id_token_claims(keys: &StaticSigningKeyProvider, id_token: &str) -> Map<String, Value> {
    let jwks = block_on(keys.public_jwks()).unwrap();
    let header: Value = serde_json::from_slice(
        &udibo_oauth2::crypto::base64url_decode(id_token.split('.').next().unwrap()).unwrap(),
    )
    .unwrap();
    let jwk = jwks
        .keys
        .iter()
        .find(|jwk| jwk["kid"] == header["kid"])
        .unwrap();
    verify_jwt(id_token, jwk, &VerifyJwtOptions::default().with_clock(&At)).unwrap()
}

fn issued_id_token(response: &Response) -> String {
    assert_eq!(response.status(), StatusCode::OK, "{}", json_body(response));
    json_body(response)["id_token"]
        .as_str()
        .expect("an id_token")
        .to_owned()
}

type Call = (String, Option<String>, Option<AuthenticationContext>);

#[derive(Default)]
struct Claims {
    claims: Map<String, Value>,
    calls: Mutex<Vec<Call>>,
}

#[async_trait]
impl UserClaims<App> for Arc<Claims> {
    async fn user_claims(
        &self,
        _user: &TestUser,
        scope: Option<&Scope>,
        client: &TestClient,
        authentication_context: Option<&AuthenticationContext>,
    ) -> Result<Map<String, Value>, ServiceError> {
        self.calls.lock().unwrap().push((
            client.id.clone(),
            scope.map(ToString::to_string),
            authentication_context.cloned(),
        ));
        Ok(self.claims.clone())
    }
}

fn claims(value: Value) -> Arc<Claims> {
    Arc::new(Claims {
        claims: value.as_object().unwrap().clone(),
        calls: Mutex::default(),
    })
}

fn event() -> AuthenticationContext {
    AuthenticationContext {
        auth_time: Some(NOW - 30),
        acr: Some("urn:example:mfa".to_owned()),
        amr: Some(vec!["pwd".to_owned(), "otp".to_owned()]),
    }
}

mod id_tokens {
    use super::*;

    #[test]
    fn mints_a_verifiable_id_token_for_an_openid_scoped_user_grant() {
        let context = context();
        let keys = keys();
        let grant = SignIn {
            nonce: Some("n-0S6_WzA2Mj"),
            event: Some(event()),
            ..SignIn::default()
        };
        let server = oidc(&context, grant, &keys);
        let id_token = issued_id_token(&sign_in(&server, "app", "openid%20profile"));
        let claims = id_token_claims(&keys, &id_token);
        assert_eq!(
            Value::Object(claims),
            json!({
                "sub": "user-1",
                "iss": ISSUER,
                "aud": "app",
                "iat": NOW,
                "exp": NOW + 3600,
                "nonce": "n-0S6_WzA2Mj",
                "auth_time": NOW - 30,
                "acr": "urn:example:mfa",
            })
        );
    }

    #[test]
    fn lets_the_protocol_claims_win_over_user_claims() {
        let context = context();
        let keys = keys();
        let hook = claims(json!({
            "email": "ada@example.com",
            "sub": "evil", "iss": "evil", "aud": "evil", "iat": 1, "exp": 1,
            "nonce": "evil", "auth_time": 1, "acr": "evil",
        }));
        let server = builder(&context, SignIn::default())
            .signing_keys(keys.clone())
            .user_claims(hook.clone())
            .build()
            .unwrap();
        let id_token = issued_id_token(&sign_in(&server, "app", "openid"));
        let claims = id_token_claims(&keys, &id_token);
        assert_eq!(claims["email"], "ada@example.com");
        assert_eq!(claims["sub"], "user-1");
        assert_eq!(claims["iss"], ISSUER);
        assert_eq!(claims["aud"], "app");
        assert_eq!(claims["iat"], NOW);
        assert_eq!(claims["exp"], NOW + 3600);
        for absent in ["nonce", "auth_time", "acr"] {
            assert!(!claims.contains_key(absent), "{absent}");
        }
        assert_eq!(
            *hook.calls.lock().unwrap(),
            [("app".to_owned(), Some("openid".to_owned()), None)]
        );
    }

    #[test]
    fn hands_user_claims_the_tokens_authentication_context() {
        let context = context();
        let hook = claims(json!({}));
        let server = builder(
            &context,
            SignIn {
                event: Some(event()),
                ..SignIn::default()
            },
        )
        .signing_keys(keys())
        .user_claims(hook.clone())
        .build()
        .unwrap();
        issued_id_token(&sign_in(&server, "app", "openid"));
        assert_eq!(hook.calls.lock().unwrap()[0].2, Some(event()));
    }

    #[test]
    fn leaves_out_the_id_token_without_openid_a_user_signing_keys_an_issuer_or_for_a_grant_that_issues_none()
     {
        let keys = keys();
        let cases: Vec<(&str, Server, &str)> = vec![
            (
                "no openid",
                oidc(&context(), SignIn::default(), &keys),
                "profile",
            ),
            (
                "no user",
                oidc(
                    &context(),
                    SignIn {
                        user: false,
                        ..SignIn::default()
                    },
                    &keys,
                ),
                "openid",
            ),
            (
                "no signing keys",
                builder(&context(), SignIn::default()).build().unwrap(),
                "openid",
            ),
            (
                "grant issues none",
                oidc(
                    &context(),
                    SignIn {
                        issues_id_token: false,
                        ..SignIn::default()
                    },
                    &keys,
                ),
                "openid",
            ),
            (
                "empty issuer",
                {
                    let context =
                        Arc::new(MemoryContext::<App>::with_clock(Some(""), Arc::new(At)));
                    context
                        .clients
                        .add(
                            TestClient {
                                id: "app".to_owned(),
                                id_alg: None,
                            },
                            Some("secret"),
                            None,
                        )
                        .unwrap();
                    oidc(&context, SignIn::default(), &keys)
                },
                "openid",
            ),
        ];
        for (name, server, scope) in cases {
            let response = sign_in(&server, "app", scope);
            assert_eq!(response.status(), StatusCode::OK, "{name}");
            assert!(json_body(&response).get("id_token").is_none(), "{name}");
        }
    }

    #[test]
    fn signs_with_the_clients_algorithm_and_refuses_one_with_no_current_key() {
        let context = context();
        let keys = keys();
        let server = oidc(&context, SignIn::default(), &keys);
        let id_token = issued_id_token(&sign_in(&server, "quantum", "openid"));
        let header: Value = serde_json::from_slice(
            &udibo_oauth2::crypto::base64url_decode(id_token.split('.').next().unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(header["alg"], "ML-DSA-44");
        assert_eq!(id_token_claims(&keys, &id_token)["aud"], "quantum");
        let error = block_on(server.try_handle_token_request(&token_request(
            "lonely",
            &format!("grant_type={SIGN_IN}&scope=openid"),
        )))
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
        assert_eq!(
            error.description(),
            Some(
                "client lonely requests ML-DSA-65 ID tokens, but no current ML-DSA-65 signing key is configured"
            )
        );
    }

    #[test]
    fn issues_an_id_token_exactly_at_the_budget_and_refuses_one_byte_over() {
        let context = context();
        let keys = keys();
        let size = issued_id_token(&sign_in(
            &oidc(&context, SignIn::default(), &keys),
            "app",
            "openid",
        ))
        .len();
        let at_budget = builder(&context, SignIn::default())
            .signing_keys(keys.clone())
            .max_id_token_bytes(NonZeroUsize::new(size).unwrap())
            .build()
            .unwrap();
        assert_eq!(
            issued_id_token(&sign_in(&at_budget, "app", "openid")).len(),
            size
        );
        let under = builder(&context, SignIn::default())
            .signing_keys(keys)
            .max_id_token_bytes(NonZeroUsize::new(size - 1).unwrap())
            .build()
            .unwrap();
        let error = block_on(under.try_handle_token_request(&token_request(
            "app",
            &format!("grant_type={SIGN_IN}&scope=openid"),
        )))
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
        assert_eq!(
            error.description().unwrap(),
            format!(
                "the ES256 ID token for client app is {size} bytes, over the {}-byte max_id_token_bytes budget: release fewer claims, sign with a smaller algorithm, or raise max_id_token_bytes for clients that keep ID tokens out of cookies",
                size - 1
            )
        );
    }

    #[test]
    fn leaves_an_oversized_id_token_out_of_a_refresh_response_and_keeps_one_at_the_budget() {
        let context = context();
        let keys = keys();
        let refreshing = SignIn {
            refresh: true,
            ..SignIn::default()
        };
        let generous = builder(&context, refreshing.clone())
            .signing_keys(keys.clone())
            .refresh_token(RefreshTokenGrant::new().with_clock(Arc::new(At)))
            .build()
            .unwrap();
        let first = sign_in(&generous, "app", "openid");
        let size = issued_id_token(&first).len();
        assert_eq!(json_body(&first)["refresh_token"], "refresh-1");

        let tight = builder(&context, refreshing)
            .signing_keys(keys.clone())
            .refresh_token(RefreshTokenGrant::new().with_clock(Arc::new(At)))
            .max_id_token_bytes(NonZeroUsize::new(size - 1).unwrap())
            .build()
            .unwrap();
        let refreshed = block_on(tight.handle_token_request(&token_request(
            "app",
            "grant_type=refresh_token&refresh_token=refresh-1",
        )));
        assert_eq!(
            refreshed.status(),
            StatusCode::OK,
            "{}",
            json_body(&refreshed)
        );
        let body = json_body(&refreshed);
        assert!(body.get("id_token").is_none(), "{body}");
        assert!(
            body["refresh_token"]
                .as_str()
                .is_some_and(|value| value != "refresh-1")
        );

        let exact = builder(
            &context,
            SignIn {
                refresh: true,
                ..SignIn::default()
            },
        )
        .signing_keys(keys.clone())
        .refresh_token(RefreshTokenGrant::new().with_clock(Arc::new(At)))
        .max_id_token_bytes(NonZeroUsize::new(size).unwrap())
        .build()
        .unwrap();
        let refreshed = block_on(exact.handle_token_request(&token_request(
            "app",
            &format!(
                "grant_type=refresh_token&refresh_token={}",
                body["refresh_token"].as_str().unwrap()
            ),
        )));
        let id_token = issued_id_token(&refreshed);
        assert_eq!(id_token.len(), size);
        assert_eq!(id_token_claims(&keys, &id_token)["sub"], "user-1");
    }
}

mod prepared_id_tokens {
    use super::*;

    fn server_with(
        context: &Context,
        prepare: Prepare,
        hook: &Arc<Claims>,
        keys: &Arc<StaticSigningKeyProvider>,
    ) -> Server {
        builder(
            context,
            SignIn {
                nonce: Some("issued"),
                prepare,
                ..SignIn::default()
            },
        )
        .signing_keys(keys.clone())
        .user_claims(hook.clone())
        .build()
        .unwrap()
    }

    fn scopes(hook: &Claims) -> Vec<Option<String>> {
        hook.calls
            .lock()
            .unwrap()
            .iter()
            .map(|call| call.1.clone())
            .collect()
    }

    #[test]
    fn answers_with_the_id_token_built_before_the_save() {
        let context = context();
        let keys = keys();
        let hook = claims(json!({}));
        let server = server_with(&context, Prepare::Saved, &hook, &keys);
        let id_token = issued_id_token(&sign_in(&server, "app", "openid"));
        assert_eq!(id_token_claims(&keys, &id_token)["nonce"], "issued");
        assert_eq!(scopes(&hook), [Some("openid".to_owned())]);
    }

    #[test]
    fn builds_the_id_token_after_the_save_for_a_grant_that_never_prepares() {
        let context = context();
        let keys = keys();
        let hook = claims(json!({}));
        let server = server_with(&context, Prepare::Never, &hook, &keys);
        let id_token = issued_id_token(&sign_in(&server, "app", "openid"));
        assert_eq!(id_token_claims(&keys, &id_token)["nonce"], "issued");
        assert_eq!(scopes(&hook), [Some("openid".to_owned())]);
    }

    #[test]
    fn rebuilds_the_id_token_when_the_grant_returns_another_token_than_it_prepared() {
        let context = context();
        let keys = keys();
        let hook = claims(json!({}));
        let server = server_with(&context, Prepare::OtherNonce("prepared"), &hook, &keys);
        let id_token = issued_id_token(&sign_in(&server, "app", "openid"));
        assert_eq!(id_token_claims(&keys, &id_token)["nonce"], "issued");
        assert_eq!(hook.calls.lock().unwrap().len(), 2);
    }

    #[test]
    fn rebuilds_the_id_token_when_the_saved_token_has_another_scope() {
        let context = context();
        let keys = keys();
        let hook = claims(json!({}));
        let server = server_with(&context, Prepare::NarrowedTo("openid"), &hook, &keys);
        let response = sign_in(&server, "app", "openid%20profile");
        issued_id_token(&response);
        assert_eq!(json_body(&response)["scope"], "openid");
        assert_eq!(
            scopes(&hook),
            [Some("openid profile".to_owned()), Some("openid".to_owned())]
        );
    }

    #[test]
    fn answers_with_the_last_prepared_id_token() {
        let context = context();
        let keys = keys();
        let hook = claims(json!({}));
        let server = server_with(&context, Prepare::Twice("first"), &hook, &keys);
        let id_token = issued_id_token(&sign_in(&server, "app", "openid"));
        assert_eq!(id_token_claims(&keys, &id_token)["nonce"], "issued");
        assert_eq!(hook.calls.lock().unwrap().len(), 2);
    }

    #[test]
    fn refuses_a_prepared_token_of_another_type_as_a_hidden_server_error() {
        let context = context();
        let keys = keys();
        let hook = claims(json!({}));
        let server = server_with(&context, Prepare::WrongType, &hook, &keys);
        let response = sign_in(&server, "app", "openid");
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = json_body(&response);
        assert_eq!(body["error"], "server_error");
        assert!(!String::from_utf8_lossy(response.body()).contains("another type"));
        assert!(
            block_on(context.token_store().get_token("access-openid"))
                .unwrap()
                .is_none()
        );
    }
}

mod userinfo {
    use super::*;

    fn userinfo_request(token: Option<&str>) -> Request {
        let mut request = http::Request::builder().uri(format!("{ISSUER}/userinfo"));
        if let Some(token) = token {
            request = request.header(AUTHORIZATION, format!("Bearer {token}"));
        }
        request.body(Bytes::new()).unwrap()
    }

    fn userinfo(server: &Server, token: Option<&str>) -> Response {
        block_on(server.handle_userinfo_request(&userinfo_request(token)))
    }

    #[test]
    fn answers_sub_and_the_user_claims_uncached() {
        let context = context();
        let hook = claims(json!({"email": "ada@example.com", "sub": "evil"}));
        let server = builder(
            &context,
            SignIn {
                event: Some(event()),
                ..SignIn::default()
            },
        )
        .signing_keys(keys())
        .user_claims(hook.clone())
        .build()
        .unwrap();
        sign_in(&server, "app", "openid%20email");
        hook.calls.lock().unwrap().clear();
        let response = userinfo(&server, Some("access-openid-email"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(
            json_body(&response),
            json!({"email": "ada@example.com", "sub": "user-1"})
        );
        assert_eq!(
            *hook.calls.lock().unwrap(),
            [(
                "app".to_owned(),
                Some("openid email".to_owned()),
                Some(event())
            )]
        );
    }

    #[test]
    fn answers_403_insufficient_scope_challenging_for_openid_when_a_valid_token_lacks_it() {
        let context = context();
        let server = oidc(&context, SignIn::default(), &keys());
        sign_in(&server, "app", "profile");
        let response = userinfo(&server, Some("access-profile"));
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(json_body(&response)["error"], "insufficient_scope");
        assert_eq!(
            response.headers()[WWW_AUTHENTICATE],
            "Bearer realm=\"Service\", error=\"insufficient_scope\", error_description=\"insufficient scope\", scope=\"openid\""
        );
    }

    #[test]
    fn answers_refusals_as_problem_details_when_the_server_says_so() {
        let context = context();
        let server = builder(&context, SignIn::default())
            .signing_keys(keys())
            .error_format(udibo_oauth2::error::ErrorFormat::ProblemDetails)
            .build()
            .unwrap();
        let response = userinfo(&server, Some("nope"));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");
        let body = json_body(&response);
        assert_eq!(body["error"], "invalid_token");
        assert_eq!(body["status"], 401);
        assert!(
            response.headers()[WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .contains("error=\"invalid_token\"")
        );
        let token = block_on(server.handle_token_request(&token_request("app", "grant_type=nope")));
        assert_eq!(
            token.headers()[CONTENT_TYPE],
            "application/json;charset=UTF-8"
        );
    }

    #[test]
    fn answers_401_invalid_token_for_an_unknown_or_expired_token() {
        let context = context();
        let server = oidc(&context, SignIn::default(), &keys());
        let response = userinfo(&server, Some("nope"));
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(&response)["error"], "invalid_token");
        assert!(
            response.headers()[WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .contains("error=\"invalid_token\"")
        );
    }

    #[test]
    fn answers_401_with_a_bare_challenge_when_no_token_is_presented() {
        let context = context();
        let server = oidc(&context, SignIn::default(), &keys());
        let response = userinfo(&server, None);
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[WWW_AUTHENTICATE],
            "Bearer realm=\"Service\""
        );
    }

    #[test]
    fn refuses_a_machine_token_as_invalid_token() {
        let context = context();
        let server = oidc(
            &context,
            SignIn {
                user: false,
                ..SignIn::default()
            },
            &keys(),
        );
        sign_in(&server, "app", "openid");
        let error =
            block_on(server.try_handle_userinfo_request(&userinfo_request(Some("access-openid"))))
                .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidToken);
        assert_eq!(
            error.description(),
            Some("access token has no resource owner")
        );
        assert!(error.headers().contains_key(WWW_AUTHENTICATE));
    }

    #[test]
    fn serves_userinfo_without_signing_keys_as_the_typescript_does() {
        let context = context();
        let server = builder(&context, SignIn::default()).build().unwrap();
        sign_in(&server, "app", "openid");
        let response = userinfo(&server, Some("access-openid"));
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_body(&response), json!({"sub": "user-1"}));
    }

    struct ProofKey {
        key: ProofSigningKey,
        jwk: Value,
        jkt: String,
    }

    impl ProofKey {
        fn new() -> Self {
            let key = ProofSigningKey::from_slice(&[7; 32]).unwrap();
            let point = key.verifying_key().to_sec1_bytes();
            let x = base64url_encode(&point[1..33]);
            let y = base64url_encode(&point[33..65]);
            let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
            Self {
                key,
                jwk: json!({"kty": "EC", "crv": "P-256", "x": x, "y": y}),
                jkt: base64url_encode(&Sha256::digest(canonical.as_bytes())),
            }
        }

        fn proof(&self, jti: &str, htu: &str, token: &str) -> String {
            let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk});
            let claims = json!({
                "jti": jti,
                "htm": "GET",
                "htu": htu,
                "iat": NOW,
                "ath": base64url_encode(&Sha256::digest(token.as_bytes())),
            });
            let input = format!(
                "{}.{}",
                base64url_encode(header.to_string().as_bytes()),
                base64url_encode(claims.to_string().as_bytes())
            );
            let signature: Signature = self.key.sign(input.as_bytes());
            format!("{input}.{}", base64url_encode(&signature.to_bytes()))
        }
    }

    #[test]
    fn accepts_a_dpop_bound_token_with_a_proof_naming_the_userinfo_url_only() {
        let key = ProofKey::new();
        let mut context = MemoryContext::<App>::with_clock(Some(ISSUER), Arc::new(At));
        context.endpoints.userinfo = Some("https://id.example.com/me".to_owned());
        context
            .clients
            .add(
                TestClient {
                    id: "app".to_owned(),
                    id_alg: None,
                },
                Some("secret"),
                None,
            )
            .unwrap();
        context.users.add(TestUser, "password").unwrap();
        let context = Arc::new(context);
        let server = builder(
            &context,
            SignIn {
                confirmation: Some(TokenConfirmation {
                    jkt: key.jkt.clone(),
                }),
                ..SignIn::default()
            },
        )
        .dpop(DpopOptions::new(MemoryDpopReplayStore::new()))
        .build()
        .unwrap();
        block_on(context.tokens.save({
            let mut token = Token::new(
                "bound",
                TestClient {
                    id: "app".to_owned(),
                    id_alg: None,
                },
            );
            token.user = Some(TestUser);
            token.scope = Some("openid".parse().unwrap());
            token.access_token_expires_at = Some(At.now() + Duration::from_secs(600));
            token.confirmation = Some(TokenConfirmation {
                jkt: key.jkt.clone(),
            });
            token
        }))
        .unwrap();
        let request = |jti: &str, htu: &str| {
            http::Request::builder()
                .uri(format!("{ISSUER}/userinfo"))
                .header(AUTHORIZATION, "DPoP bound")
                .header("DPoP", key.proof(jti, htu, "bound"))
                .body(Bytes::new())
                .unwrap()
        };
        let response =
            block_on(server.handle_userinfo_request(&request("one", "https://id.example.com/me")));
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "{}",
            json_body(&response)
        );
        let response = block_on(
            server.handle_userinfo_request(&request("two", &format!("{ISSUER}/userinfo"))),
        );
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(&response)["error"], "invalid_dpop_proof");
    }
}

mod hook_failures {
    use super::*;
    use udibo_oauth2::authorization::signing_keys::{Jwks, SigningKeyProvider};

    const MARKER: &str = "hook-internal-marker";

    struct FailingClaims;

    #[async_trait]
    impl UserClaims<App> for FailingClaims {
        async fn user_claims(
            &self,
            _user: &TestUser,
            _scope: Option<&udibo_oauth2::scope::Scope>,
            _client: &TestClient,
            _authentication_context: Option<&AuthenticationContext>,
        ) -> Result<Map<String, Value>, ServiceError> {
            Err(std::io::Error::other(MARKER).into())
        }
    }

    struct FailingKeys;

    #[async_trait]
    impl SigningKeyProvider for FailingKeys {
        async fn signing_key(
            &self,
            _alg: Option<SigningAlgorithm>,
        ) -> Result<SigningKey, ServiceError> {
            Err(std::io::Error::other(MARKER).into())
        }

        async fn public_jwks(&self) -> Result<Jwks, ServiceError> {
            Err(std::io::Error::other(MARKER).into())
        }
    }

    fn assert_hidden_server_error(response: &Response) {
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(json_body(response)["error"], "server_error");
        assert!(!format!("{:?}", response.headers()).contains(MARKER));
        assert!(!String::from_utf8_lossy(response.body()).contains(MARKER));
    }

    #[test]
    fn answers_a_failing_user_claims_hook_at_the_token_endpoint_as_a_hidden_server_error() {
        let context = context();
        let server = builder(&context, SignIn::default())
            .signing_keys(keys())
            .user_claims(FailingClaims)
            .build()
            .unwrap();
        assert_hidden_server_error(&sign_in(&server, "app", "openid"));
    }

    #[test]
    fn saves_nothing_when_a_prepared_id_token_fails() {
        let context = context();
        let grant = SignIn {
            prepare: Prepare::Saved,
            ..SignIn::default()
        };
        let failing_claims = builder(&context, grant.clone())
            .signing_keys(keys())
            .user_claims(FailingClaims)
            .build()
            .unwrap();
        assert_hidden_server_error(&sign_in(&failing_claims, "app", "openid"));
        let failing_keys = builder(&context, grant)
            .signing_keys(Arc::new(FailingKeys))
            .build()
            .unwrap();
        assert_hidden_server_error(&sign_in(&failing_keys, "app", "openid"));
        assert!(
            block_on(context.token_store().get_token("access-openid"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn answers_a_failing_signing_key_provider_at_the_token_endpoint_as_a_hidden_server_error() {
        let context = context();
        let server = builder(&context, SignIn::default())
            .signing_keys(Arc::new(FailingKeys))
            .build()
            .unwrap();
        assert_hidden_server_error(&sign_in(&server, "app", "openid"));
    }

    #[test]
    fn answers_a_failing_user_claims_hook_at_userinfo_as_a_hidden_server_error() {
        let context = context();
        let server = builder(&context, SignIn::default())
            .user_claims(FailingClaims)
            .build()
            .unwrap();
        let issued = sign_in(&server, "app", "openid");
        assert_eq!(issued.status(), StatusCode::OK);
        let token = json_body(&issued)["access_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let response = block_on(
            server.handle_userinfo_request(
                &http::Request::builder()
                    .uri(format!("{ISSUER}/userinfo"))
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(Bytes::new())
                    .unwrap(),
            ),
        );
        assert_hidden_server_error(&response);
    }
}

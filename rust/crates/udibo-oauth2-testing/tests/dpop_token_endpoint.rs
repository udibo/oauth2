//! DPoP proofs (RFC 9449) at the authorization server's token endpoint,
//! through the client credentials grant over the in-memory stores.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_executor::block_on;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HOST, PRAGMA};
use http::{Method, StatusCode};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use udibo_oauth2::authorization::grants::ClientCredentialsGrant;
use udibo_oauth2::authorization::{
    AuthenticatedClient, AuthorizationServer, Grant, IssuedToken, TokenBinding, TokenRequest,
};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::crypto::base64url_encode;
use udibo_oauth2::dpop::{DPOP_NONCE, DpopNonceOptions, DpopOptions, MemoryDpopReplayStore};
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{Client, Token, User};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{Resolver, StaticResolver, TokenReader, TokenStore, async_trait};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::MemoryContext;

const ISSUER: &str = "https://auth.example.com";
const TOKEN_URL: &str = "https://auth.example.com/token";
const NOW: u64 = 1_700_000_000;
const NO_BIND: &str = "urn:example:no-bind";

#[derive(Clone, Debug)]
struct TestClient {
    id: String,
    dpop: bool,
}

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn grants(&self) -> &[GrantType] {
        if self.id == "no-grants" {
            return &[];
        }
        static GRANTS: std::sync::LazyLock<Vec<GrantType>> = std::sync::LazyLock::new(|| {
            vec![
                GrantType::ClientCredentials,
                NO_BIND.parse::<GrantType>().unwrap(),
            ]
        });
        &GRANTS
    }

    fn dpop_bound_access_tokens(&self) -> bool {
        self.dpop
    }
}

#[derive(Clone, Debug)]
struct TestUser(String);

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.0))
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

#[derive(Clone, Copy, Debug)]
struct At;

impl Clock for At {
    fn now(&self) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(NOW)
    }
}

/// A grant that issues an unbound token whatever the request proved.
struct NoBind;

#[async_trait]
impl Grant<App, Context> for NoBind {
    fn grant_type(&self) -> &GrantType {
        static GRANT_TYPE: std::sync::LazyLock<GrantType> =
            std::sync::LazyLock::new(|| NO_BIND.parse().unwrap());
        &GRANT_TYPE
    }

    fn issues_id_token(&self) -> bool {
        false
    }

    async fn token(
        &self,
        _request: &TokenRequest<'_>,
        context: &Context,
        client: &AuthenticatedClient<App>,
        _binding: Option<&TokenBinding>,
    ) -> Result<IssuedToken<App>, OAuth2Error> {
        let token = Token::new("unbound", client.client.clone());
        Ok(IssuedToken::Access(context.tokens.save(token).await?))
    }
}

struct ProofKey {
    key: SigningKey,
    jwk: Value,
    jkt: String,
}

impl ProofKey {
    fn new(seed: u8) -> Self {
        let key = SigningKey::from_slice(&[seed; 32]).unwrap();
        let point = key.verifying_key().to_sec1_bytes();
        let x = base64url_encode(&point[1..33]);
        let y = base64url_encode(&point[33..65]);
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let jkt = base64url_encode(&Sha256::digest(canonical.as_bytes()));
        Self {
            key,
            jwk: json!({"kty": "EC", "crv": "P-256", "x": x, "y": y}),
            jkt,
        }
    }

    fn proof(&self, jti: &str, htu: &str, nonce: Option<&str>) -> String {
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk});
        let mut claims = json!({"jti": jti, "htm": "POST", "htu": htu, "iat": NOW});
        if let Some(nonce) = nonce {
            claims["nonce"] = json!(nonce);
        }
        let input = format!(
            "{}.{}",
            base64url_encode(header.to_string().as_bytes()),
            base64url_encode(claims.to_string().as_bytes())
        );
        let signature: Signature = self.key.sign(input.as_bytes());
        format!("{input}.{}", base64url_encode(&signature.to_bytes()))
    }
}

struct Nonces {
    exempt: Option<&'static str>,
    asked: Arc<AtomicUsize>,
}

/// Nonces with the default `required`.
struct Always;

#[async_trait]
impl DpopNonceOptions<App> for Always {
    async fn issue(&self) -> Result<String, ServiceError> {
        Ok("server-nonce".to_owned())
    }

    async fn check(&self, nonce: &str) -> Result<bool, ServiceError> {
        Ok(nonce == "server-nonce")
    }
}

#[async_trait]
impl DpopNonceOptions<App> for Nonces {
    async fn issue(&self) -> Result<String, ServiceError> {
        Ok("server-nonce".to_owned())
    }

    async fn check(&self, nonce: &str) -> Result<bool, ServiceError> {
        Ok(nonce == "server-nonce")
    }

    async fn required(&self, client: Option<&TestClient>) -> Result<bool, ServiceError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        Ok(client.map(|client| client.id.as_str()) != self.exempt)
    }
}

struct Fixture {
    server: Server,
    context: Context,
}

fn dpop_options() -> DpopOptions<App> {
    DpopOptions::new(MemoryDpopReplayStore::new().with_clock(At))
}

fn fixture_with(
    issuer: Option<&str>,
    token_endpoint: Option<&str>,
    dpop: Option<DpopOptions<App>>,
) -> Fixture {
    let mut context = MemoryContext::<App>::with_clock(issuer, Arc::new(At));
    context.endpoints.token = token_endpoint.map(str::to_owned);
    context
        .clients
        .add(
            TestClient {
                id: "no-grants".to_owned(),
                dpop: false,
            },
            Some("secret"),
            None,
        )
        .unwrap();
    for (id, dpop) in [("app", false), ("bound", true)] {
        context
            .clients
            .add(
                TestClient {
                    id: id.to_owned(),
                    dpop,
                },
                Some("secret"),
                None,
            )
            .unwrap();
    }
    let resolver = StaticResolver::new(context);
    let context = block_on(
        <StaticResolver<MemoryContext<App>> as Resolver<App>>::resolve(
            &resolver,
            &http::Request::new(()).into_parts().0,
        ),
    )
    .unwrap();
    let mut builder = AuthorizationServer::builder(resolver)
        .clock(Arc::new(At))
        .client_credentials(ClientCredentialsGrant::new())
        .grant(NoBind);
    if let Some(dpop) = dpop {
        builder = builder.dpop(dpop);
    }
    Fixture {
        server: builder.build().unwrap(),
        context,
    }
}

fn fixture() -> Fixture {
    fixture_with(Some(ISSUER), None, Some(dpop_options()))
}

fn token_request(client: &str, grant_type: &str, proof: Option<&str>) -> Request {
    let mut builder = http::Request::builder()
        .method(Method::POST)
        .uri("https://internal.example.net/token")
        .header(HOST, "internal.example.net")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(AUTHORIZATION, encode_basic_auth(client, "secret"));
    if let Some(proof) = proof {
        builder = builder.header("DPoP", proof);
    }
    builder
        .body(Bytes::from(format!("grant_type={grant_type}")))
        .unwrap()
}

fn send(fixture: &Fixture, request: &Request) -> (Response, Value) {
    let response = block_on(fixture.server.handle_token_request(request));
    let body = serde_json::from_slice(response.body()).unwrap();
    (response, body)
}

fn stored(fixture: &Fixture, body: &Value) -> Option<Token<App>> {
    block_on(
        fixture
            .context
            .tokens
            .get_token(body["access_token"].as_str().unwrap()),
    )
    .unwrap()
}

#[test]
fn binds_the_token_of_a_request_with_a_valid_proof_to_its_key() {
    let fixture = fixture();
    let key = ProofKey::new(7);
    let request = token_request(
        "app",
        "client_credentials",
        Some(&key.proof("p1", TOKEN_URL, None)),
    );
    let (response, body) = send(&fixture, &request);
    assert_eq!(response.status(), StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    let token = stored(&fixture, &body).unwrap();
    assert_eq!(token.confirmation.unwrap().jkt, key.jkt);
}

#[test]
fn leaves_a_request_without_a_proof_unchanged() {
    let fixture = fixture();
    let (response, body) = send(&fixture, &token_request("app", "client_credentials", None));
    assert_eq!(response.status(), StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    assert!(stored(&fixture, &body).unwrap().confirmation.is_none());
}

#[test]
fn checks_htu_against_the_configured_token_endpoint_not_the_host() {
    let fixture = fixture();
    let key = ProofKey::new(7);
    let forged = key.proof("p1", "https://internal.example.net/token", None);
    let (response, body) = send(
        &fixture,
        &token_request("app", "client_credentials", Some(&forged)),
    );
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_dpop_proof");

    let configured = fixture_with(
        Some(ISSUER),
        Some("https://edge.example.com/oauth/token"),
        Some(dpop_options()),
    );
    let proof = key.proof("p2", "https://edge.example.com/oauth/token", None);
    let (response, body) = send(
        &configured,
        &token_request("app", "client_credentials", Some(&proof)),
    );
    assert_eq!(response.status(), StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "DPoP");
}

#[test]
fn refuses_a_replayed_proof() {
    let fixture = fixture();
    let proof = ProofKey::new(7).proof("once", TOKEN_URL, None);
    let request = token_request("app", "client_credentials", Some(&proof));
    assert_eq!(send(&fixture, &request).0.status(), StatusCode::OK);
    let (response, body) = send(&fixture, &request);
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_dpop_proof");
}

#[test]
fn ignores_a_dpop_header_when_the_server_has_no_dpop_option() {
    let fixture = fixture_with(Some(ISSUER), None, None);
    let request = token_request("app", "client_credentials", Some("not even a JWS"));
    let (response, body) = send(&fixture, &request);
    assert_eq!(response.status(), StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
}

#[test]
fn refuses_a_dpop_bound_client_without_a_proof() {
    let fixture = fixture();
    let (response, body) = send(
        &fixture,
        &token_request("bound", "client_credentials", None),
    );
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_dpop_proof");
    assert_eq!(body["error_description"], "DPoP proof required");
}

#[test]
fn gives_a_dpop_bound_client_a_bound_token_with_a_proof() {
    let fixture = fixture();
    let key = ProofKey::new(9);
    let request = token_request(
        "bound",
        "client_credentials",
        Some(&key.proof("p1", TOKEN_URL, None)),
    );
    let (response, body) = send(&fixture, &request);
    assert_eq!(response.status(), StatusCode::OK, "{body}");
    assert_eq!(
        stored(&fixture, &body).unwrap().confirmation.unwrap().jkt,
        key.jkt
    );
}

#[test]
fn refuses_and_revokes_a_token_a_grant_left_unbound_for_a_dpop_bound_client() {
    let fixture = fixture();
    let request = token_request(
        "bound",
        NO_BIND,
        Some(&ProofKey::new(9).proof("p1", TOKEN_URL, None)),
    );
    let (response, body) = send(&fixture, &request);
    assert_eq!(
        response.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "{body}"
    );
    assert!(
        block_on(fixture.context.tokens.get_token("unbound"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn gives_an_ordinary_client_a_bearer_token_from_a_grant_that_does_not_bind() {
    let fixture = fixture();
    let request = token_request(
        "app",
        NO_BIND,
        Some(&ProofKey::new(9).proof("p1", TOKEN_URL, None)),
    );
    let (response, body) = send(&fixture, &request);
    assert_eq!(response.status(), StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
}

#[test]
fn is_a_server_error_for_a_dpop_bound_client_without_a_dpop_option() {
    let fixture = fixture_with(Some(ISSUER), None, None);
    let (response, body) = send(
        &fixture,
        &token_request("bound", "client_credentials", None),
    );
    assert_eq!(
        response.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "{body}"
    );
    assert_eq!(body["error"], "server_error");
}

#[test]
fn is_a_server_error_when_no_token_endpoint_url_resolves() {
    let fixture = fixture_with(None, None, Some(dpop_options()));
    let (response, body) = send(&fixture, &token_request("app", "client_credentials", None));
    assert_eq!(
        response.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "{body}"
    );
    assert_eq!(body["error"], "server_error");
}

#[test]
fn asks_for_the_server_nonce_then_accepts_a_proof_carrying_it() {
    let asked = Arc::new(AtomicUsize::new(0));
    let fixture = fixture_with(
        Some(ISSUER),
        None,
        Some(dpop_options().with_nonce(Nonces {
            exempt: None,
            asked: asked.clone(),
        })),
    );
    let key = ProofKey::new(7);
    let first = token_request(
        "app",
        "client_credentials",
        Some(&key.proof("p1", TOKEN_URL, None)),
    );
    let (response, body) = send(&fixture, &first);
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "use_dpop_nonce");
    assert_eq!(response.headers()[DPOP_NONCE], "server-nonce");
    assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[PRAGMA], "no-cache");

    let retried = token_request(
        "app",
        "client_credentials",
        Some(&key.proof("p2", TOKEN_URL, Some("server-nonce"))),
    );
    let (response, body) = send(&fixture, &retried);
    assert_eq!(response.status(), StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    assert_eq!(asked.load(Ordering::SeqCst), 2);
}

#[test]
fn lets_the_required_hook_exempt_a_client() {
    let fixture = fixture_with(
        Some(ISSUER),
        None,
        Some(dpop_options().with_nonce(Nonces {
            exempt: Some("app"),
            asked: Arc::new(AtomicUsize::new(0)),
        })),
    );
    let request = token_request(
        "app",
        "client_credentials",
        Some(&ProofKey::new(7).proof("p1", TOKEN_URL, None)),
    );
    let (response, body) = send(&fixture, &request);
    assert_eq!(response.status(), StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "DPoP");
}

#[test]
fn advertises_es256_proofs_in_metadata_only_when_dpop_is_configured() {
    let metadata = |fixture: &Fixture| {
        let request = http::Request::builder()
            .uri(format!("{ISSUER}/.well-known/oauth-authorization-server"))
            .body(Bytes::new())
            .unwrap();
        let response = block_on(fixture.server.handle_metadata_request(&request));
        serde_json::from_slice::<Value>(response.body()).unwrap()
    };
    assert_eq!(
        metadata(&fixture())["dpop_signing_alg_values_supported"],
        json!(["ES256"])
    );
    assert!(
        metadata(&fixture_with(Some(ISSUER), None, None))
            .get("dpop_signing_alg_values_supported")
            .is_none()
    );
}

#[test]
fn requires_a_nonce_from_every_client_when_the_hook_names_no_exemption() {
    let fixture = fixture_with(Some(ISSUER), None, Some(dpop_options().with_nonce(Always)));
    let request = token_request(
        "app",
        "client_credentials",
        Some(&ProofKey::new(7).proof("p1", TOKEN_URL, None)),
    );
    let (response, body) = send(&fixture, &request);
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "use_dpop_nonce");
}

#[test]
fn serves_bearer_clients_and_refuses_every_proof_when_the_endpoint_is_unparsable() {
    let fixture = fixture_with(Some(ISSUER), Some("/token"), Some(dpop_options()));
    let (response, body) = send(&fixture, &token_request("app", "client_credentials", None));
    assert_eq!(response.status(), StatusCode::OK, "{body}");
    assert_eq!(body["token_type"], "Bearer");
    let request = token_request(
        "app",
        "client_credentials",
        Some(&ProofKey::new(7).proof("p1", "/token", None)),
    );
    let (response, body) = send(&fixture, &request);
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_dpop_proof");
    assert_eq!(body["error_description"], "DPoP proof htu does not match");
}

#[test]
fn authenticates_and_authorizes_the_client_before_checking_the_proof() {
    let fixture = fixture();
    let garbage = Some("not a proof");
    let mut wrong_secret = token_request("app", "client_credentials", garbage);
    wrong_secret.headers_mut().insert(
        AUTHORIZATION,
        encode_basic_auth("app", "wrong").parse().unwrap(),
    );
    let (response, body) = send(&fixture, &wrong_secret);
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_client");
    let (response, body) = send(
        &fixture,
        &token_request("no-grants", "client_credentials", garbage),
    );
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "unauthorized_client");
}

#[test]
fn checks_the_proof_before_the_grant_issues() {
    let fixture = fixture();
    let (response, body) = send(
        &fixture,
        &token_request("app", NO_BIND, Some("not a proof")),
    );
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_dpop_proof");
    assert!(
        block_on(fixture.context.tokens.get_token("unbound"))
            .unwrap()
            .is_none()
    );
}

/// Nonces whose store is down.
struct BrokenNonces;

#[async_trait]
impl DpopNonceOptions<App> for BrokenNonces {
    async fn issue(&self) -> Result<String, ServiceError> {
        Err(std::io::Error::other("nonce-internal-marker").into())
    }

    async fn check(&self, _nonce: &str) -> Result<bool, ServiceError> {
        Err(std::io::Error::other("nonce-internal-marker").into())
    }
}

#[test]
fn answers_a_failing_nonce_store_as_a_hidden_server_error() {
    let fixture = fixture_with(
        Some(ISSUER),
        None,
        Some(dpop_options().with_nonce(BrokenNonces)),
    );
    for nonce in [None, Some("server-nonce")] {
        let request = token_request(
            "app",
            "client_credentials",
            Some(&ProofKey::new(7).proof(&format!("p-{nonce:?}"), TOKEN_URL, nonce)),
        );
        let (response, body) = send(&fixture, &request);
        assert_eq!(
            response.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "{body}"
        );
        assert_eq!(body["error"], "server_error");
        assert!(!body.to_string().contains("nonce-internal-marker"));
        assert!(!format!("{:?}", response.headers()).contains("nonce-internal-marker"));
    }
}

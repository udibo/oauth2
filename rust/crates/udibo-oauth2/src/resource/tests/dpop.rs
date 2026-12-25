use crate::error::ServiceError;
use serde_json::Value;

use super::*;
use crate::crypto::{
    Active, Provider, SignatureAlgorithm, base64url_encode, jwk_thumbprint, sha256,
};
use crate::dpop::{DpopNonceOptions, MemoryDpopReplayStore};
use crate::models::TokenConfirmation;

const ORIGIN: &str = "https://api.example.com";

struct ProofKey {
    key: <Active as Provider>::SigningKey,
    public: Value,
    jkt: String,
}

impl ProofKey {
    fn generate() -> Self {
        let key = Active::generate_signing_key(SignatureAlgorithm::Es256).unwrap();
        let public = serde_json::to_value(Active::public_jwk(&key)).unwrap();
        let jkt = jwk_thumbprint(public.as_object().unwrap()).unwrap();
        Self { key, public, jkt }
    }

    fn proof(&self, access_token: &str, changes: Value) -> String {
        let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.public});
        let mut claims = json!({
            "jti": format!("proof-{}", base64url_encode(&crate::crypto::random_bytes::<12>())),
            "htm": "GET",
            "htu": format!("{ORIGIN}/orders"),
            "iat": now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs(),
            "ath": base64url_encode(&sha256(access_token.as_bytes())),
        });
        let claims_object = claims.as_object_mut().unwrap();
        for (name, value) in changes.as_object().unwrap() {
            if value.is_null() {
                claims_object.remove(name);
            } else {
                claims_object.insert(name.clone(), value.clone());
            }
        }
        let input = format!(
            "{}.{}",
            base64url_encode(header.to_string().as_bytes()),
            base64url_encode(claims.to_string().as_bytes())
        );
        let signature = Active::sign(&self.key, input.as_bytes()).unwrap();
        format!("{input}.{}", base64url_encode(&signature))
    }
}

struct OriginContext {
    tokens: Tokens,
    origin: Option<String>,
}

impl ResourceContext<App> for OriginContext {
    type TokenReader = Tokens;

    fn token_reader(&self) -> &Tokens {
        &self.tokens
    }

    fn origin(&self) -> Option<&str> {
        self.origin.as_deref()
    }
}

type DpopServer = ResourceServer<App, StaticResolver<OriginContext>>;

fn bound(value: &str, key: Option<&ProofKey>) -> Token<App> {
    let mut token = token(value, None, Some(now() + Duration::from_secs(3600)));
    token.confirmation = key.map(|key| TokenConfirmation {
        jkt: key.jkt.clone(),
    });
    token
}

fn setup(tokens: Vec<Token<App>>, origin: Option<&str>) -> DpopServer {
    let tokens = tokens
        .into_iter()
        .map(|token| (token.access_token.expose_secret().to_owned(), token))
        .collect();
    let context = OriginContext {
        tokens: Tokens(tokens),
        origin: origin.map(str::to_owned),
    };
    ResourceServer::new(StaticResolver::new(context)).with_clock(Arc::new(Fixed(now())))
}

fn dpop_server(tokens: Vec<Token<App>>) -> DpopServer {
    setup(tokens, Some(ORIGIN)).with_dpop(DpopOptions::new(
        MemoryDpopReplayStore::new().with_clock(Fixed(now())),
    ))
}

fn call(
    server: &DpopServer,
    authorization: &str,
    proof: Option<&str>,
) -> Result<Option<String>, OAuth2Error> {
    let mut request = http::Request::get("http://internal:8080/orders?page=2")
        .header(AUTHORIZATION, authorization);
    if let Some(proof) = proof {
        request = request.header("dpop", proof);
    }
    let request = request.body(Bytes::new()).unwrap();
    block_on(server.authenticate(&request, None)).map(|context| context.user().cloned())
}

#[test]
fn accepts_a_bound_token_with_a_proof_from_its_key() {
    let key = ProofKey::generate();
    let server = dpop_server(vec![bound("t", Some(&key))]);
    let user = call(&server, "DPoP t", Some(&key.proof("t", json!({})))).unwrap();
    assert_eq!(user.as_deref(), Some("u1"));
}

#[test]
fn refuses_a_bound_token_presented_as_a_bearer_token() {
    let key = ProofKey::generate();
    let server = dpop_server(vec![bound("t", Some(&key))]);
    let error = call(&server, "Bearer t", None).unwrap_err();
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(error.code(), ErrorCode::InvalidToken);
    let challenge = challenge(&error).unwrap();
    assert!(
        challenge.starts_with("Bearer realm=\"Service\", error=\"invalid_token\""),
        "{challenge}"
    );
    assert!(
        challenge.contains("DPoP realm=\"Service\", algs=\"ES256\", error=\"invalid_token\""),
        "{challenge}"
    );
}

#[test]
fn refuses_an_unbound_token_presented_under_the_dpop_scheme() {
    let key = ProofKey::generate();
    let server = dpop_server(vec![bound("t", None)]);
    let error = call(&server, "DPoP t", Some(&key.proof("t", json!({})))).unwrap_err();
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(error.code(), ErrorCode::InvalidToken);
}

#[test]
fn still_accepts_an_unbound_token_as_a_bearer_token() {
    let server = dpop_server(vec![bound("t", None)]);
    assert!(call(&server, "Bearer t", None).is_ok());
}

#[test]
fn refuses_a_missing_or_mismatched_proof_as_invalid_dpop_proof() {
    let key = ProofKey::generate();
    let other = ProofKey::generate();
    let cases = [
        ("no proof", None),
        ("another key", Some(other.proof("t", json!({})))),
        ("no ath", Some(key.proof("t", json!({"ath": null})))),
        (
            "another token",
            Some(key.proof("t", json!({"ath": "AAAA"}))),
        ),
        (
            "the request's own host",
            Some(key.proof("t", json!({"htu": "http://internal:8080/orders"}))),
        ),
        (
            "another method",
            Some(key.proof("t", json!({"htm": "POST"}))),
        ),
    ];
    for (label, proof) in cases {
        let server = dpop_server(vec![bound("t", Some(&key))]);
        let error = call(&server, "DPoP t", proof.as_deref()).unwrap_err();
        assert_eq!(error.status(), StatusCode::UNAUTHORIZED, "{label}");
        assert_eq!(error.code(), ErrorCode::InvalidDpopProof, "{label}");
        let challenge = challenge(&error).unwrap();
        assert!(
            challenge.starts_with(
                "Bearer realm=\"Service\", DPoP realm=\"Service\", algs=\"ES256\", error=\"invalid_dpop_proof\""
            ),
            "{label}: {challenge}"
        );
    }
}

#[test]
fn refuses_a_replayed_proof() {
    let key = ProofKey::generate();
    let server = dpop_server(vec![bound("t", Some(&key))]);
    let proof = key.proof("t", json!({}));
    assert!(call(&server, "DPoP t", Some(&proof)).is_ok());
    let error = call(&server, "DPoP t", Some(&proof)).unwrap_err();
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(error.code(), ErrorCode::InvalidDpopProof);
}

struct Nonce;

#[async_trait]
impl DpopNonceOptions<App> for Nonce {
    async fn issue(&self) -> Result<String, ServiceError> {
        Ok("rs-nonce".into())
    }

    async fn check(&self, nonce: &str) -> Result<bool, ServiceError> {
        Ok(nonce == "rs-nonce")
    }
}

#[test]
fn asks_for_the_server_nonce_with_a_401() {
    let key = ProofKey::generate();
    let server = setup(vec![bound("t", Some(&key))], Some(ORIGIN)).with_dpop(
        DpopOptions::new(MemoryDpopReplayStore::new().with_clock(Fixed(now()))).with_nonce(Nonce),
    );
    let error = call(&server, "DPoP t", Some(&key.proof("t", json!({})))).unwrap_err();
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(error.headers().get("dpop-nonce").unwrap(), "rs-nonce");
    assert!(
        challenge(&error)
            .unwrap()
            .contains("error=\"use_dpop_nonce\"")
    );
    let retried = key.proof("t", json!({"nonce": "rs-nonce"}));
    assert!(call(&server, "DPoP t", Some(&retried)).is_ok());
}

#[test]
fn is_a_server_error_when_no_origin_is_configured() {
    let key = ProofKey::generate();
    let server = setup(vec![bound("t", Some(&key))], None)
        .with_dpop(DpopOptions::new(MemoryDpopReplayStore::new()));
    let error = call(&server, "DPoP t", Some(&key.proof("t", json!({})))).unwrap_err();
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[test]
fn checks_htu_against_a_configured_dpop_url() {
    let key = ProofKey::generate();
    let server = setup(vec![bound("t", Some(&key))], None)
        .with_dpop(DpopOptions::new(
            MemoryDpopReplayStore::new().with_clock(Fixed(now())),
        ))
        .with_dpop_url(|head, _| {
            Url::parse(&format!("https://edge.example.com{}", head.uri.path())).ok()
        });
    let proof = key.proof("t", json!({"htu": "https://edge.example.com/orders"}));
    assert!(call(&server, "DPoP t", Some(&proof)).is_ok());
    let error = call(&server, "DPoP t", Some(&key.proof("t", json!({})))).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidDpopProof);
}

#[test]
fn without_dpop_does_not_read_the_dpop_scheme() {
    let key = ProofKey::generate();
    let server = setup(vec![bound("t", Some(&key))], Some(ORIGIN));
    let error = call(&server, "DPoP t", Some(&key.proof("t", json!({})))).unwrap_err();
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(error.code(), ErrorCode::AccessDenied);
    assert_eq!(challenge(&error), Some("Bearer realm=\"Service\""));
}

#[test]
fn without_dpop_refuses_a_bound_token_as_a_bearer_token() {
    let key = ProofKey::generate();
    let server = setup(vec![bound("t", Some(&key)), bound("u", None)], Some(ORIGIN));
    let error = call(&server, "Bearer t", None).unwrap_err();
    assert_eq!(error.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(error.code(), ErrorCode::InvalidToken);
    assert!(call(&server, "Bearer u", None).is_ok());
}

#[test]
fn accept_bound_tokens_as_bearer_opts_out_without_dpop() {
    let key = ProofKey::generate();
    let server =
        setup(vec![bound("t", Some(&key))], Some(ORIGIN)).with_accept_bound_tokens_as_bearer(true);
    assert!(call(&server, "Bearer t", None).is_ok());
    let with_dpop =
        dpop_server(vec![bound("t", Some(&key))]).with_accept_bound_tokens_as_bearer(true);
    let error = call(&with_dpop, "Bearer t", None).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidToken);
}

#[test]
fn reads_the_dpop_scheme_in_any_case() {
    let key = ProofKey::generate();
    let server = dpop_server(vec![bound("t", Some(&key))]);
    let request = http::Request::get("https://api.example.com/orders")
        .header(AUTHORIZATION, "  dPoP   t  ")
        .body(Bytes::new())
        .unwrap();
    let presented = server.presented_token(&request).unwrap();
    assert_eq!(presented.scheme, TokenScheme::Dpop);
    assert_eq!(presented.access_token.expose_secret(), "t");
    assert!(format!("{server:?}").contains("dpop: Some"));
}

struct BrokenNonce;

#[async_trait]
impl DpopNonceOptions<App> for BrokenNonce {
    async fn issue(&self) -> Result<String, ServiceError> {
        Err(std::io::Error::other("nonce-hunter2").into())
    }

    async fn check(&self, _nonce: &str) -> Result<bool, ServiceError> {
        Err(std::io::Error::other("nonce-hunter2").into())
    }
}

#[test]
fn answers_a_failing_nonce_store_as_a_hidden_server_error() {
    let key = ProofKey::generate();
    let server = setup(vec![bound("t", Some(&key))], Some(ORIGIN)).with_dpop(
        DpopOptions::new(MemoryDpopReplayStore::new().with_clock(Fixed(now())))
            .with_nonce(BrokenNonce),
    );
    for proof in [
        key.proof("t", json!({})),
        key.proof("t", json!({"nonce": "rs-nonce", "jti": "second"})),
    ] {
        let error = call(&server, "DPoP t", Some(&proof)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server, "{error:?}");
        assert!(!error.exposed_description().contains("hunter2"));
        assert!(!error.description().unwrap_or_default().contains("hunter2"));
        assert!(challenge(&error).is_none_or(|value| !value.contains("hunter2")));
    }
}

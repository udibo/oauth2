//! Manual in-process OAuth measurements. Run with cargo run --release.
#![allow(
    clippy::unwrap_used,
    reason = "Invalid fixtures must stop the benchmark"
)]
#![allow(clippy::print_stdout, reason = "Command-line benchmark output")]
use async_trait::async_trait;
use bytes::Bytes;
use http::{Request, Response};
use serde_json::json;
use std::{
    borrow::Cow,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use udibo_oauth2::{
    OAuth2Types,
    basic_auth::encode_basic_auth,
    bff::{EncryptedCookieSessionStore, SessionData, SessionStore},
    client::{
        TokenBundle,
        dpop::{DpopKey, DpopProofClaims, create_dpop_proof},
    },
    crypto::{PrivateKey, PublicKeyAlgorithm, VerifyingKey, base64url_encode, random_token},
    dpop::{DpopOptions, MemoryDpopReplayStore},
    error::ServiceError,
    models::{AuthorizationCode, Client, GrantType, RefreshToken, Token, User},
    pkce::generate_code_challenge,
    resource::{JwksTokenReader, JwtAccessTokenClaims, JwtAccessTokenMapper, ResourceServer},
    services::{
        AuthorizationCodeService, ResourceContext, StaticResolver, TokenReader, TokenStore,
    },
    transport::{HttpClient, HttpError, HttpLimits},
};
use udibo_oauth2_identity::password::{PasswordHasher, PasswordIdentityService};
use udibo_oauth2_testing::server::MemoryAuthorizationServer;
use url::Url;

const ISS: &str = "https://auth.example.com";
const API: &str = "https://api.example.com";
#[derive(Debug, Clone)]
struct App;
#[derive(Debug, Clone)]
struct Registration;
#[derive(Debug, Clone)]
struct Person;
impl OAuth2Types for App {
    type Client = Registration;
    type User = Person;
}
impl Client for Registration {
    fn id(&self) -> &str {
        "client-1"
    }
    fn grants(&self) -> &[GrantType] {
        &[
            GrantType::AuthorizationCode,
            GrantType::RefreshToken,
            GrantType::ClientCredentials,
        ]
    }
}
impl User for Person {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed("user-1")
    }
    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed("bench"))
    }
}
#[async_trait]
impl JwtAccessTokenMapper<App> for App {
    async fn client(&self, _: &JwtAccessTokenClaims) -> Result<Registration, ServiceError> {
        Ok(Registration)
    }
    async fn user(&self, _: &JwtAccessTokenClaims) -> Result<Option<Person>, ServiceError> {
        Ok(Some(Person))
    }
}
#[derive(Clone)]
struct Keys(Bytes, Arc<AtomicUsize>);
#[async_trait]
impl HttpClient for Keys {
    async fn send(&self, _: Request<Bytes>, _: HttpLimits) -> Result<Response<Bytes>, HttpError> {
        assert_eq!(self.1.fetch_add(1, Ordering::Relaxed), 0);
        Ok(Response::new(self.0.clone()))
    }
}
#[derive(Clone)]
struct Context(Arc<dyn TokenReader<App>>);
impl ResourceContext<App> for Context {
    type TokenReader = dyn TokenReader<App>;
    fn token_reader(&self) -> &Self::TokenReader {
        self.0.as_ref()
    }
    fn origin(&self) -> Option<&str> {
        Some(API)
    }
}
async fn grant(case: &str, n: usize) -> Duration {
    let issuer = MemoryAuthorizationServer::<App>::builder()
        .user(Person, "password")
        .client(Registration, Some("secret"), Some("user-1"))
        .build()
        .unwrap();
    let mut requests = Vec::with_capacity(n);
    for _ in 0..n {
        let value = random_token(32);
        let body = match case {
            "code" => {
                let verifier = random_token(32);
                let mut code = AuthorizationCode::<App>::new(
                    value.clone(),
                    SystemTime::now() + Duration::from_secs(600),
                    Registration,
                    Person,
                );
                code.challenge = Some(generate_code_challenge(&verifier));
                code.challenge_method = Some("S256".to_owned());
                issuer.context().codes.save(code).await.unwrap();
                format!("grant_type=authorization_code&code={value}&code_verifier={verifier}")
            }
            "refresh" => {
                let mut token = Token::<App>::new(random_token(32), Registration);
                token.user = Some(Person);
                let mut refresh = RefreshToken::new(token, value.clone());
                refresh.family_id = Some(random_token(32));
                refresh.family_created_at = Some(SystemTime::now());
                issuer
                    .context()
                    .tokens
                    .save_refresh_token(refresh)
                    .await
                    .unwrap();
                format!("grant_type=refresh_token&refresh_token={value}")
            }
            _ => "grant_type=client_credentials".to_owned(),
        };
        requests.push(
            Request::post("http://localhost/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .header("authorization", encode_basic_auth("client-1", "secret"))
                .body(Bytes::from(body))
                .unwrap(),
        );
    }
    let t = Instant::now();
    for req in &requests {
        let response = issuer.server().handle_token_request(req).await;
        assert_eq!(response.status(), 200);
    }
    t.elapsed()
}

fn memory(i: usize) {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status")
        && let Some(row) = status.lines().find(|s| s.starts_with("VmRSS:"))
    {
        println!("{i} {row}");
    }
}
async fn batch(case: &str, n: usize) -> Duration {
    if matches!(case, "code" | "refresh" | "credentials") {
        return grant(case, n).await;
    }
    if case == "password" {
        let hasher = PasswordIdentityService::new();
        let t = Instant::now();
        for _ in 0..n {
            std::hint::black_box(hasher.hash("benchmark").await);
        }
        return t.elapsed();
    }
    if case == "cookie" {
        let store = EncryptedCookieSessionStore::builder(random_token(32))
            .build()
            .unwrap();
        let mut session = SessionData::new(TokenBundle::new("access"), SystemTime::now());
        session.refresh_token = Some("refresh".into());
        session.user = Some(serde_json::from_value(json!({"sub":"user-1"})).unwrap());
        let value = store.create(session).await.unwrap();
        let t = Instant::now();
        for _ in 0..n {
            let row = store.read(&value).await.unwrap().unwrap();
            store.update(&value, row).await.unwrap();
        }
        return t.elapsed();
    }
    let alg = PublicKeyAlgorithm::Es256;
    let key = PrivateKey::generate(alg).unwrap();
    let mut jwk = key.public_jwk();
    jwk.insert("kid".into(), json!("key"));
    jwk.insert("alg".into(), json!("ES256"));
    let dpop = DpopKey::generate().unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut claims = json!({"iss":ISS,"aud":API,"client_id":"client-1","sub":"user-1","jti":"token-1","iat":now-60,"exp":if case=="expired"{now-45}else{now+3600},"scope":"read write"});
    if case == "dpop" {
        let public = dpop.public_jwk();
        let canonical = json!({"crv":"P-256","kty":"EC","x":public.get("x"),"y":public.get("y")});
        claims.as_object_mut().unwrap().insert(
            "cnf".into(),
            json!({"jkt":generate_code_challenge(&canonical.to_string())}),
        );
    }
    let header = json!({"alg":"ES256","typ":"at+jwt","kid":"key"});
    let message = format!(
        "{}.{}",
        base64url_encode(header.to_string().as_bytes()),
        base64url_encode(claims.to_string().as_bytes())
    );
    let sig = key.sign(message.as_bytes()).unwrap();
    if case == "signature" {
        let public = VerifyingKey::from_jwk(alg, &jwk).unwrap();
        let t = Instant::now();
        for _ in 0..n {
            assert!(public.verify(message.as_bytes(), &sig));
        }
        return t.elapsed();
    }
    let token = format!("{message}.{}", base64url_encode(&sig));
    let hits = Arc::new(AtomicUsize::new(0));
    let keys = Keys(Bytes::from(json!({"keys":[jwk]}).to_string()), hits.clone());
    let reader = JwksTokenReader::<App, _, _>::new(ISS, [API], App, keys)
        .unwrap()
        .with_jwks_uri(Url::parse(&format!("{ISS}/jwks")).unwrap());
    reader.get_token(&token).await.unwrap();
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    let mut api = ResourceServer::<App, _>::new(StaticResolver::new(Context(Arc::new(reader))));
    if case == "dpop" {
        api = api.with_dpop(DpopOptions::new(MemoryDpopReplayStore::new()));
    }
    let target = Url::parse(API).unwrap();
    let mut requests = Vec::new();
    for _ in 0..n {
        let req = Request::get(target.as_str());
        let req = match case {
            "missing" => req,
            "broken" => req.header("authorization", "Bearer broken"),
            "dpop" => {
                let proof = create_dpop_proof(
                    &dpop,
                    &DpopProofClaims::new("GET", &target).with_access_token(&token),
                )
                .unwrap();
                req.header("authorization", format!("DPoP {token}"))
                    .header("dpop", proof)
            }
            _ => req.header("authorization", format!("Bearer {token}")),
        };
        requests.push(req.body(Bytes::new()).unwrap());
    }
    if case == "memory" {
        let req = requests.first().unwrap();
        for _ in 0..10000 {
            api.authenticate(req, None).await.unwrap();
        }
        memory(0);
        for i in 1..=100000 {
            api.authenticate(req, None).await.unwrap();
            if i % 10000 == 0 {
                memory(i);
            }
        }
        return Duration::ZERO;
    }
    let t = Instant::now();
    for req in &requests {
        let result = api.authenticate(req, None).await;
        match case {
            "missing" => assert_eq!(result.err().unwrap().code().as_str(), "access_denied"),
            "broken" | "expired" => {
                assert_eq!(result.err().unwrap().code().as_str(), "invalid_token")
            }
            _ => {
                result.unwrap();
            }
        }
    }
    t.elapsed()
}

fn main() {
    // Static linking has no package import. Measure a fresh executable
    // through argument handling and process exit, before starting Tokio.
    if std::env::args().nth(1).as_deref() == Some("--startup") {
        return;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let cases = "bearer signature dpop code refresh credentials cookie missing broken expired password memory";
    let args: Vec<_> = std::env::args().skip(1).collect();
    for arg in &args {
        assert!(
            cases.split_whitespace().any(|case| case == arg),
            "unknown case {arg}"
        );
    }
    for case in cases
        .split_whitespace()
        .filter(|c| args.is_empty() || args.iter().any(|a| a == c))
    {
        if std::env::var_os("SMOKE").is_some() || case == "memory" {
            println!("{case}");
            runtime.block_on(batch(case, 1));
            continue;
        }
        let n = match case {
            "password" => 2,
            "broken" | "missing" => 20000,
            "cookie" | "code" | "refresh" | "credentials" => 5000,
            _ => 1500,
        };
        let measure = || runtime.block_on(batch(case, n)).as_secs_f64() / n as f64;
        measure();
        let mut last = measure();
        for i in 0..40 {
            let time = measure();
            println!("{case} {last} {time}");
            if (time / last - 1.0).abs() < 0.05 {
                println!("mean {case} {}", 2.0 / (time + last));
                break;
            }
            last = time;
            assert!(i < 39, "unstable {case}");
        }
    }
}

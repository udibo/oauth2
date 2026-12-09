#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking"
)]

use crate::error::ServiceError;
use std::collections::HashMap;

use futures_executor::block_on;
use http::StatusCode;
use serde_json::json;

use super::*;
use crate::crypto::base64url_encode;
use crate::models::{Client, TokenConfirmation};
use crate::transport::HttpError;

const ISSUER: &str = "https://auth.example.com";
const JWKS_URI: &str = "https://auth.example.com/jwks";
const API: &str = "https://api.example.com";
const NOW: u64 = 1_700_000_000;

#[derive(Clone, Debug, PartialEq, Eq)]
struct TestClient(String);

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = String;
}

struct Mapper;

#[async_trait]
impl JwtAccessTokenMapper<App> for Mapper {
    async fn client(&self, claims: &JwtAccessTokenClaims) -> Result<TestClient, ServiceError> {
        Ok(TestClient(claims.client_id.clone()))
    }

    async fn user(&self, claims: &JwtAccessTokenClaims) -> Result<Option<String>, ServiceError> {
        Ok((claims.sub != claims.client_id).then(|| claims.sub.clone()))
    }
}

#[derive(Debug)]
struct TestClock(Mutex<SystemTime>);

impl TestClock {
    fn at(seconds: u64) -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
        )))
    }

    fn advance(&self, by: Duration) {
        let mut now = self.0.lock().unwrap();
        *now += by;
    }

    fn set_millis(&self, millis: u64) {
        *self.0.lock().unwrap() = SystemTime::UNIX_EPOCH + Duration::from_millis(millis);
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

type Answer = Result<(StatusCode, String), fn() -> HttpError>;
type SlowFetch = Option<(Arc<TestClock>, Duration)>;

#[derive(Clone, Default)]
struct FakeHttp {
    routes: Arc<Mutex<HashMap<String, Answer>>>,
    hits: Arc<Mutex<Vec<String>>>,
    limits: Arc<Mutex<Vec<HttpLimits>>>,
    slow: Arc<Mutex<SlowFetch>>,
}

impl FakeHttp {
    fn take_time(&self, clock: &Arc<TestClock>, by: Duration) {
        *self.slow.lock().unwrap() = Some((clock.clone(), by));
    }

    fn serve(&self, url: &str, status: StatusCode, body: impl Into<String>) {
        self.routes
            .lock()
            .unwrap()
            .insert(url.to_owned(), Ok((status, body.into())));
    }

    fn json(&self, url: &str, body: Value) {
        self.serve(url, StatusCode::OK, body.to_string());
    }

    fn fail(&self, url: &str, error: fn() -> HttpError) {
        self.routes
            .lock()
            .unwrap()
            .insert(url.to_owned(), Err(error));
    }

    fn hits(&self, url: &str) -> usize {
        self.hits
            .lock()
            .unwrap()
            .iter()
            .filter(|hit| *hit == url)
            .count()
    }

    fn total(&self) -> usize {
        self.hits.lock().unwrap().len()
    }
}

#[async_trait]
impl HttpClient for FakeHttp {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let url = request.uri().to_string();
        assert_eq!(request.method(), Method::GET);
        assert_eq!(request.headers()[ACCEPT], "application/json");
        self.hits.lock().unwrap().push(url.clone());
        self.limits.lock().unwrap().push(limits);
        YieldOnce(false).await;
        let slow = self.slow.lock().unwrap().clone();
        if let Some((clock, by)) = slow {
            clock.advance(by);
        }
        let answer = self.routes.lock().unwrap().get(&url).cloned();
        match answer {
            Some(Ok((status, body))) => Ok(http::Response::builder()
                .status(status)
                .body(Bytes::from(body))
                .unwrap()),
            Some(Err(error)) => Err(error()),
            None => Ok(http::Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Bytes::new())
                .unwrap()),
        }
    }
}

struct YieldOnce(bool);

impl std::future::Future for YieldOnce {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if self.0 {
            return std::task::Poll::Ready(());
        }
        self.0 = true;
        context.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

type Sign = Box<dyn Fn(&[u8]) -> Vec<u8>>;

struct Signer {
    jwk: Value,
    sign: Sign,
    algorithm: SignatureAlgorithm,
    kid: Option<String>,
}

impl Signer {
    fn new(algorithm: SignatureAlgorithm, kid: &str) -> Self {
        let key = Active::generate_signing_key(algorithm).unwrap();
        let jwk = serde_json::to_value(Active::public_jwk(&key)).unwrap();
        Self::from_parts(
            algorithm,
            kid,
            jwk,
            Box::new(move |input| Active::sign(&key, input).unwrap()),
        )
    }

    fn from_parts(algorithm: SignatureAlgorithm, kid: &str, jwk: Value, sign: Sign) -> Self {
        Self {
            jwk,
            sign,
            algorithm,
            kid: Some(kid.to_owned()),
        }
    }

    fn es256(kid: &str) -> Self {
        Self::new(SignatureAlgorithm::Es256, kid)
    }

    fn public(&self) -> Value {
        let mut jwk = self.jwk.clone();
        jwk["alg"] = json!(self.algorithm.as_str());
        if let Some(kid) = &self.kid {
            jwk["kid"] = json!(kid);
        }
        jwk
    }

    fn token_with(&self, header: Value, claims: Value) -> String {
        let mut full = json!({"alg": self.algorithm.as_str(), "typ": "at+jwt"});
        if let Some(kid) = &self.kid {
            full["kid"] = json!(kid);
        }
        merge(&mut full, header);
        let mut payload = default_claims();
        merge(&mut payload, claims);
        let input = format!(
            "{}.{}",
            base64url_encode(full.to_string().as_bytes()),
            base64url_encode(payload.to_string().as_bytes())
        );
        let signature = (self.sign)(input.as_bytes());
        format!("{input}.{}", base64url_encode(&signature))
    }

    fn token(&self, claims: Value) -> String {
        self.token_with(json!({}), claims)
    }
}

fn merge(target: &mut Value, changes: Value) {
    let target = target.as_object_mut().unwrap();
    for (name, value) in changes.as_object().unwrap() {
        if value.is_null() {
            target.remove(name);
        } else {
            target.insert(name.clone(), value.clone());
        }
    }
}

fn default_claims() -> Value {
    json!({
        "iss": ISSUER,
        "sub": "user-1",
        "aud": API,
        "exp": NOW + 600,
        "iat": NOW,
        "jti": "jti-1",
        "client_id": "web",
    })
}

struct Setup {
    http: FakeHttp,
    clock: Arc<TestClock>,
}

impl Setup {
    fn new(keys: &[&Signer]) -> Self {
        let http = FakeHttp::default();
        http.json(
            JWKS_URI,
            json!({"keys": keys.iter().map(|key| key.public()).collect::<Vec<_>>()}),
        );
        Self {
            http,
            clock: TestClock::at(NOW),
        }
    }

    fn publish(&self, keys: &[&Signer]) {
        self.http.json(
            JWKS_URI,
            json!({"keys": keys.iter().map(|key| key.public()).collect::<Vec<_>>()}),
        );
    }

    fn reader(&self) -> JwksTokenReader<App, Mapper, FakeHttp> {
        self.discovering()
            .with_jwks_uri(Url::parse(JWKS_URI).unwrap())
    }

    fn discovering(&self) -> JwksTokenReader<App, Mapper, FakeHttp> {
        JwksTokenReader::new(ISSUER, [API], Mapper, self.http.clone())
            .unwrap()
            .with_clock(self.clock.clone())
    }
}

fn read(reader: &JwksTokenReader<App, Mapper, FakeHttp>, token: &str) -> Option<Token<App>> {
    block_on(reader.get_token(token)).unwrap()
}

fn error(reader: &JwksTokenReader<App, Mapper, FakeHttp>, token: &str) -> OAuth2Error {
    OAuth2Error::from(block_on(reader.get_token(token)).unwrap_err())
}

mod valid_tokens {
    use super::*;

    #[test]
    fn accepts_an_es256_token_signed_by_a_published_key() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let token = read(
            &setup.reader(),
            &key.token(json!({"scope": "read write", "role": "admin"})),
        )
        .unwrap();
        assert_eq!(token.client, TestClient("web".to_owned()));
        assert_eq!(token.user.as_deref(), Some("user-1"));
        assert_eq!(token.scope, Some("read write".parse().unwrap()));
        assert_eq!(
            token.access_token_expires_at,
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(NOW + 600))
        );
        let claims = token.claims.unwrap();
        assert_eq!(claims["role"], "admin");
        assert_eq!(claims["jti"], "jti-1");
        assert_eq!(
            setup.http.limits.lock().unwrap()[0],
            HttpLimits::new(DEFAULT_JWKS_TIMEOUT, DEFAULT_MAX_KEY_SET_BYTES)
        );
    }

    #[test]
    fn hands_the_mapper_the_validated_claims() {
        struct Capture(Mutex<Option<JwtAccessTokenClaims>>);

        #[async_trait]
        impl JwtAccessTokenMapper<App> for Capture {
            async fn client(
                &self,
                claims: &JwtAccessTokenClaims,
            ) -> Result<TestClient, ServiceError> {
                *self.0.lock().unwrap() = Some(claims.clone());
                Ok(TestClient(claims.client_id.clone()))
            }
        }

        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let capture = Arc::new(Capture(Mutex::default()));
        struct Shared(Arc<Capture>);
        #[async_trait]
        impl JwtAccessTokenMapper<App> for Shared {
            async fn client(
                &self,
                claims: &JwtAccessTokenClaims,
            ) -> Result<TestClient, ServiceError> {
                self.0.client(claims).await
            }
        }
        let reader = JwksTokenReader::new(
            ISSUER,
            [API, "other"],
            Shared(capture.clone()),
            setup.http.clone(),
        )
        .unwrap()
        .with_clock(setup.clock.clone())
        .with_jwks_uri(Url::parse(JWKS_URI).unwrap());
        let token = block_on(reader.get_token(&key.token(json!({
            "aud": ["other", "x"],
            "nbf": NOW - 5,
            "scp": ["a", "b"],
        }))))
        .unwrap()
        .unwrap();
        assert!(token.user.is_none(), "the default mapper reads no user");
        let claims = capture.0.lock().unwrap().clone().unwrap();
        assert_eq!(claims.iss, ISSUER);
        assert_eq!(claims.sub, "user-1");
        assert_eq!(claims.aud, Audience::Many(vec!["other".into(), "x".into()]));
        assert_eq!(claims.exp, (NOW + 600) as f64);
        assert_eq!(claims.iat, NOW as f64);
        assert_eq!(claims.nbf, Some((NOW - 5) as f64));
        assert_eq!(
            (claims.client_id.as_str(), claims.jti.as_str()),
            ("web", "jti-1")
        );
        assert_eq!(claims.scope.as_deref(), Some("a b"));
    }

    #[test]
    fn a_failing_mapper_fails_the_read_as_a_hidden_server_error() {
        struct Broken;

        #[async_trait]
        impl JwtAccessTokenMapper<App> for Broken {
            async fn client(
                &self,
                _claims: &JwtAccessTokenClaims,
            ) -> Result<TestClient, ServiceError> {
                Err(std::io::Error::other("mapper-internal-marker").into())
            }
        }

        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = JwksTokenReader::new(ISSUER, [API], Broken, setup.http.clone())
            .unwrap()
            .with_clock(setup.clock.clone())
            .with_jwks_uri(Url::parse(JWKS_URI).unwrap());
        let error =
            OAuth2Error::from(block_on(reader.get_token(&key.token(json!({})))).unwrap_err());
        assert_eq!(error.code(), ErrorCode::Server);
        assert!(
            !error
                .exposed_description()
                .contains("mapper-internal-marker")
        );
        assert!(
            !error
                .description()
                .unwrap_or_default()
                .contains("mapper-internal-marker")
        );
    }

    #[test]
    fn reads_an_act_chain_and_a_dpop_key_binding() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let token = read(
            &setup.reader(),
            &key.token(json!({
                "act": {"sub": "svc", "client_id": "api"},
                "cnf": {"jkt": "thumb"},
            })),
        )
        .unwrap();
        assert_eq!(token.actor.unwrap().client_id, "api");
        assert_eq!(
            token.confirmation,
            Some(TokenConfirmation {
                jkt: "thumb".to_owned()
            })
        );
        assert!(read(&setup.reader(), &key.token(json!({"act": {"sub": "svc"}}))).is_none());
        assert!(read(&setup.reader(), &key.token(json!({"cnf": {"jkt": ""}}))).is_none());
    }

    #[cfg(feature = "aws-lc-rs")]
    #[test]
    fn accepts_an_rs256_token_and_an_rsa_key_published_without_an_alg() {
        let key = Signer::new(SignatureAlgorithm::Rs256, "rsa");
        let setup = Setup::new(&[]);
        let mut public = key.public();
        public.as_object_mut().unwrap().remove("alg");
        setup.http.json(JWKS_URI, json!({"keys": [public]}));
        assert!(read(&setup.reader(), &key.token(json!({}))).is_some());
    }

    #[test]
    fn accepts_a_token_matching_any_configured_audience() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = JwksTokenReader::new(ISSUER, ["a", API], Mapper, setup.http.clone())
            .unwrap()
            .with_clock(setup.clock.clone())
            .with_jwks_uri(Url::parse(JWKS_URI).unwrap());
        assert!(read(&reader, &key.token(json!({"aud": ["x", API]}))).is_some());
        assert!(read(&reader, &key.token(json!({"aud": "a"}))).is_some());
    }

    #[test]
    fn accepts_a_token_without_a_kid_by_trying_every_compatible_key() {
        let other = Signer::es256("k0");
        let mut key = Signer::es256("k1");
        let setup = Setup::new(&[&other, &key]);
        key.kid = None;
        assert!(read(&setup.reader(), &key.token(json!({}))).is_some());
    }

    #[test]
    fn compares_typ_case_insensitively_with_an_optional_media_type_prefix() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader();
        for typ in ["application/at+jwt", "AT+JWT", "Application/At+Jwt"] {
            assert!(
                read(&reader, &key.token_with(json!({"typ": typ}), json!({}))).is_some(),
                "{typ}"
            );
        }
        assert!(read(&reader, &key.token_with(json!({"typ": "JWT"}), json!({}))).is_none());
        assert!(read(&reader, &key.token_with(json!({"typ": null}), json!({}))).is_none());

        let widened = setup.reader().with_types(["at+jwt", "application/JWT"]);
        assert!(read(&widened, &key.token_with(json!({"typ": "jwt"}), json!({}))).is_some());
        let unchecked = setup.reader().with_types(Vec::<String>::new());
        assert!(read(&unchecked, &key.token_with(json!({"typ": null}), json!({}))).is_some());
    }

    #[test]
    fn reads_scope_from_scope_then_scp() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let scope = |claims: Value| read(&setup.reader(), &key.token(claims)).unwrap().scope;
        assert_eq!(
            scope(json!({"scp": ["a", "b"]})),
            Some("a b".parse().unwrap())
        );
        assert_eq!(scope(json!({"scp": "c"})), Some("c".parse().unwrap()));
        assert_eq!(
            scope(json!({"scope": "d", "scp": "c"})),
            Some("d".parse().unwrap())
        );
        assert_eq!(scope(json!({"scope": "", "scp": []})), None);
        assert_eq!(scope(json!({})), None);
    }

    #[test]
    fn accepts_auth_time_acr_and_amr() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        assert!(
            read(
                &setup.reader(),
                &key.token(json!({"auth_time": NOW, "acr": "1", "amr": ["pwd"]}))
            )
            .is_some()
        );
    }

    #[test]
    fn reads_the_client_and_token_ids_from_vendor_claims() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup
            .reader()
            .with_client_id_claim("cid")
            .with_token_id_claim("uti");
        let vendor = key.token(json!({"client_id": null, "jti": null, "cid": "okta", "uti": "u1"}));
        assert_eq!(read(&reader, &vendor).unwrap().client.0, "okta");
        assert!(read(&reader, &key.token(json!({}))).is_none());
    }
}

mod rejected_tokens {
    use super::*;

    #[test]
    fn rejects_malformed_tokens_without_touching_the_network() {
        let setup = Setup::new(&[]);
        let reader = setup.reader();
        let header = base64url_encode(br#"{"alg":"ES256","typ":"at+jwt"}"#);
        let payload = base64url_encode(br#"{"sub":"u"}"#);
        for token in [
            String::new(),
            "abc".to_owned(),
            "a.b".to_owned(),
            "a.b.c.d".to_owned(),
            format!("{header}.{payload}.!!!"),
            format!("{}.{payload}.", base64url_encode(b"[1]")),
            format!("{header}.{}.", base64url_encode(b"not json")),
            format!("{}.{payload}.", base64url_encode(br#"{"alg":"none"}"#)),
        ] {
            assert!(read(&reader, &token).is_none(), "{token}");
        }
        assert_eq!(setup.http.total(), 0);
    }

    #[test]
    fn rejects_a_token_signed_by_an_unpublished_key_without_refetching() {
        let published = Signer::es256("k1");
        let forger = Signer::es256("k1");
        let setup = Setup::new(&[&published]);
        let reader = setup.reader();
        assert!(read(&reader, &published.token(json!({}))).is_some());
        setup.clock.advance(Duration::from_secs(60));
        assert!(read(&reader, &forger.token(json!({}))).is_none());
        assert_eq!(setup.http.hits(JWKS_URI), 1);
    }

    #[test]
    fn rejects_a_token_whose_kid_is_still_unknown_after_a_refetch() {
        let published = Signer::es256("k1");
        let unknown = Signer::es256("k2");
        let setup = Setup::new(&[&published]);
        assert!(read(&setup.reader(), &unknown.token(json!({}))).is_none());
    }

    #[test]
    fn rejects_claims_that_do_not_match_the_configuration() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader();
        for claims in [
            json!({"iss": "https://evil.example.com"}),
            json!({"aud": "https://other.example.com"}),
            json!({"aud": null}),
            json!({"aud": [1, 2]}),
            json!({"exp": NOW - 31}),
            json!({"exp": null}),
            json!({"exp": "9999999999"}),
            json!({"nbf": NOW + 31}),
            json!({"nbf": "0"}),
            json!({"sub": null}),
            json!({"sub": ""}),
            json!({"jti": null}),
            json!({"jti": 7}),
            json!({"client_id": null}),
            json!({"iat": null}),
            json!({"iat": "now"}),
            json!({"nonce": "n"}),
            json!({"at_hash": "h"}),
            json!({"c_hash": "h"}),
            json!({"s_hash": "h"}),
            json!({"scope": "a\u{7f}b"}),
        ] {
            assert!(
                read(&reader, &key.token(claims.clone())).is_none(),
                "{claims}"
            );
        }
    }

    #[test]
    fn rejects_an_id_token_even_when_typ_and_audience_would_pass() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader().with_types(["at+jwt", "jwt"]);
        let id_token = key.token_with(
            json!({"typ": "JWT"}),
            json!({"client_id": null, "nonce": "n", "azp": "web"}),
        );
        assert!(read(&reader, &id_token).is_none());
    }

    #[test]
    fn rejects_headers_it_does_not_accept() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader();
        for header in [
            json!({"crit": ["exp"]}),
            json!({"alg": "none"}),
            json!({"alg": "HS256"}),
            json!({"alg": "Ed25519"}),
            json!({"alg": "EdDSA"}),
            json!({"alg": "es256"}),
            json!({"alg": "RS256"}),
            json!({"alg": null}),
        ] {
            assert!(
                read(&reader, &key.token_with(header.clone(), json!({}))).is_none(),
                "{header}"
            );
        }
        let pinned = setup.reader().with_algorithms(["RS256"]).unwrap();
        assert!(read(&pinned, &key.token(json!({}))).is_none());
    }

    #[test]
    fn rejects_an_hs256_token_even_when_the_jwks_publishes_a_symmetric_key() {
        let setup = Setup::new(&[]);
        setup.http.json(
            JWKS_URI,
            json!({"keys": [{"kty": "oct", "k": base64url_encode(b"secret"), "kid": "h", "alg": "HS256"}]}),
        );
        let header = base64url_encode(br#"{"alg":"HS256","typ":"at+jwt","kid":"h"}"#);
        let payload = base64url_encode(default_claims().to_string().as_bytes());
        let token = format!("{header}.{payload}.{}", base64url_encode(b"mac"));
        assert!(read(&setup.reader(), &token).is_none());
    }

    #[test]
    fn skips_keys_it_cannot_verify_with_and_uses_the_rest() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[]);
        setup.http.json(
            JWKS_URI,
            json!({"keys": [
                {"kty": "oct", "k": "AAAA", "kid": "k1"},
                {"kty": "OKP", "crv": "Ed25519", "x": "AAAA", "kid": "k1"},
                {"kty": "EC", "crv": "P-256", "x": 1, "y": "AAAA", "kid": "k1"},
                "not a key",
                key.public(),
            ]}),
        );
        assert!(read(&setup.reader(), &key.token(json!({}))).is_some());
    }

    #[test]
    fn rejects_a_header_alg_the_published_key_does_not_carry() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[]);
        let mut public = key.public();
        public["alg"] = json!("RS256");
        setup.http.json(JWKS_URI, json!({"keys": [public]}));
        assert!(read(&setup.reader(), &key.token(json!({}))).is_none());
    }

    #[test]
    fn ignores_keys_marked_for_encryption_or_without_verify() {
        let key = Signer::es256("k1");
        for change in [
            json!({"use": "enc"}),
            json!({"key_ops": ["encrypt"]}),
            json!({"key_ops": "verify"}),
            json!({"alg": "PS999"}),
        ] {
            let setup = Setup::new(&[]);
            let mut public = key.public();
            merge(&mut public, change.clone());
            setup.http.json(JWKS_URI, json!({"keys": [public]}));
            assert!(
                read(&setup.reader(), &key.token(json!({}))).is_none(),
                "{change}"
            );
            assert_eq!(setup.http.hits(JWKS_URI), 1, "{change}");
        }
        let setup = Setup::new(&[]);
        let mut public = key.public();
        merge(
            &mut public,
            json!({"use": "sig", "key_ops": ["sign", "verify"]}),
        );
        setup.http.json(JWKS_URI, json!({"keys": [public]}));
        assert!(read(&setup.reader(), &key.token(json!({}))).is_some());
    }
}

mod clock_skew {
    use super::*;

    fn reader_at(setup: &Setup, skew: Option<Duration>) -> JwksTokenReader<App, Mapper, FakeHttp> {
        let reader = setup.reader();
        match skew {
            Some(skew) => reader.with_clock_skew(skew),
            None => reader,
        }
    }

    #[test]
    fn allows_thirty_seconds_by_default() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = reader_at(&setup, None);
        assert!(read(&reader, &key.token(json!({"exp": NOW - 29}))).is_some());
        assert!(read(&reader, &key.token(json!({"exp": NOW - 30}))).is_none());
        assert!(read(&reader, &key.token(json!({"nbf": NOW + 30}))).is_some());
        assert!(read(&reader, &key.token(json!({"nbf": NOW + 31}))).is_none());
    }

    #[test]
    fn checks_exp_in_whole_seconds_at_fractional_and_zero_skew() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = reader_at(&setup, Some(Duration::ZERO));
        setup.clock.set_millis(NOW * 1000 + 999);
        assert!(read(&reader, &key.token(json!({"exp": NOW as f64 + 0.5}))).is_some());
        assert!(read(&reader, &key.token(json!({"exp": NOW}))).is_none());
        assert!(read(&reader, &key.token(json!({"nbf": NOW}))).is_some());
        assert!(read(&reader, &key.token(json!({"nbf": NOW + 1}))).is_none());

        let half = reader_at(&setup, Some(Duration::from_millis(500)));
        assert!(read(&half, &key.token(json!({"exp": NOW as f64 - 0.25}))).is_some());
        assert!(read(&half, &key.token(json!({"exp": NOW as f64 - 0.5}))).is_none());
        assert!(read(&half, &key.token(json!({"nbf": NOW as f64 + 0.5}))).is_some());
        assert!(read(&half, &key.token(json!({"nbf": NOW as f64 + 0.75}))).is_none());
    }

    #[test]
    fn returns_the_issuers_exp_whatever_the_skew() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let token = read(&setup.reader(), &key.token(json!({"exp": NOW - 10}))).unwrap();
        assert_eq!(
            token.access_token_expires_at,
            Some(SystemTime::UNIX_EPOCH + Duration::from_secs(NOW - 10))
        );
    }
}

mod caching_and_rotation {
    use super::*;

    #[test]
    fn fetches_the_jwks_once_and_serves_later_tokens_from_cache() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader();
        for _ in 0..3 {
            assert!(read(&reader, &key.token(json!({}))).is_some());
        }
        assert_eq!(setup.http.hits(JWKS_URI), 1);
    }

    #[test]
    fn refreshes_a_stale_cache_on_the_next_read() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader();
        assert!(read(&reader, &key.token(json!({}))).is_some());
        setup.clock.advance(Duration::from_secs(600));
        assert!(read(&reader, &key.token(json!({}))).is_some());
        assert_eq!(
            setup.http.hits(JWKS_URI),
            1,
            "not stale until past the max age"
        );
        setup.clock.advance(Duration::from_secs(1));
        assert!(read(&reader, &key.token(json!({}))).is_some());
        assert_eq!(setup.http.hits(JWKS_URI), 2);
    }

    #[test]
    fn refetches_once_when_a_token_names_an_unknown_kid() {
        let old = Signer::es256("k1");
        let new = Signer::es256("k2");
        let setup = Setup::new(&[&old]);
        let reader = setup.reader();
        assert!(read(&reader, &old.token(json!({}))).is_some());
        setup.publish(&[&old, &new]);
        setup.clock.advance(Duration::from_secs(30));
        assert!(read(&reader, &new.token(json!({}))).is_some());
        assert_eq!(setup.http.hits(JWKS_URI), 2);
    }

    #[test]
    fn does_not_refetch_for_unknown_kids_within_the_minimum_interval() {
        let old = Signer::es256("k1");
        let new = Signer::es256("k2");
        let setup = Setup::new(&[&old]);
        let reader = setup.reader();
        assert!(read(&reader, &old.token(json!({}))).is_some());
        setup.publish(&[&old, &new]);
        setup.clock.advance(Duration::from_secs(29));
        for _ in 0..3 {
            assert!(read(&reader, &new.token(json!({}))).is_none());
        }
        assert_eq!(setup.http.hits(JWKS_URI), 1);
    }

    #[test]
    fn refetches_when_no_cached_key_verifies_a_kid_less_token_and_throttles_it() {
        let old = Signer::es256("k1");
        let mut new = Signer::es256("k2");
        let setup = Setup::new(&[&old]);
        let reader = setup.reader();
        assert!(read(&reader, &old.token(json!({}))).is_some());
        setup.publish(&[&old, &new]);
        new.kid = None;
        assert!(read(&reader, &new.token(json!({}))).is_none(), "throttled");
        setup.clock.advance(Duration::from_secs(30));
        assert!(read(&reader, &new.token(json!({}))).is_some());
        assert_eq!(setup.http.hits(JWKS_URI), 2);
    }

    #[test]
    fn dedupes_concurrent_fetches() {
        let key = Signer::es256("k1");
        let unknown = Signer::es256("k9");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader().with_min_fetch_interval(Duration::ZERO);
        let token = key.token(json!({}));
        let (a, b) = block_on(futures_util::future::join(
            reader.get_token(&token),
            reader.get_token(&token),
        ));
        assert!(a.unwrap().is_some() && b.unwrap().is_some());
        assert_eq!(setup.http.hits(JWKS_URI), 1, "the initial fetch is shared");

        let token = unknown.token(json!({}));
        let (a, b) = block_on(futures_util::future::join(
            reader.get_token(&token),
            reader.get_token(&token),
        ));
        assert!(a.unwrap().is_none() && b.unwrap().is_none());
        assert_eq!(setup.http.hits(JWKS_URI), 2, "one refetch for both callers");
    }

    #[test]
    fn keeps_serving_cached_keys_when_a_refresh_fails() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader();
        let token = key.token(json!({"exp": NOW + 10_000}));
        assert!(read(&reader, &token).is_some());
        setup.http.fail(JWKS_URI, || HttpError::Timeout);
        setup.clock.advance(Duration::from_secs(601));
        assert!(read(&reader, &token).is_some());
        setup.http.serve(JWKS_URI, StatusCode::OK, "{}");
        setup.clock.advance(Duration::from_secs(601));
        assert!(read(&reader, &token).is_some());
        assert_eq!(setup.http.hits(JWKS_URI), 3);
    }

    #[test]
    fn drops_cached_keys_once_refreshes_have_failed_for_the_max_stale_age() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader();
        let token = key.token(json!({"exp": NOW + 200_000}));
        assert!(read(&reader, &token).is_some());
        setup.http.fail(JWKS_URI, || HttpError::Timeout);
        setup.clock.advance(DEFAULT_JWKS_MAX_STALE);
        assert!(
            read(&reader, &token).is_some(),
            "served up to the max stale age"
        );
        setup.clock.advance(Duration::from_secs(1));
        assert_eq!(
            error(&reader, &token).code(),
            ErrorCode::TemporarilyUnavailable
        );
        setup.publish(&[&key]);
        setup.clock.advance(Duration::from_secs(30));
        assert!(
            read(&reader, &token).is_some(),
            "a successful fetch restores it"
        );
    }

    #[test]
    fn refuses_keys_that_pass_the_max_stale_age_during_a_failed_refresh() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader();
        let token = key.token(json!({"exp": NOW + 200_000}));
        assert!(read(&reader, &token).is_some());
        setup.http.fail(JWKS_URI, || HttpError::Timeout);
        setup.http.take_time(&setup.clock, Duration::from_secs(5));
        setup
            .clock
            .advance(DEFAULT_JWKS_MAX_STALE - Duration::from_secs(1));
        assert_eq!(
            error(&reader, &token).code(),
            ErrorCode::TemporarilyUnavailable
        );
    }

    #[test]
    fn counts_a_max_stale_shorter_than_the_fetch_interval_as_that_interval() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader().with_max_stale(Duration::from_secs(10));
        assert!(read(&reader, &key.token(json!({}))).is_some());
        setup.clock.advance(Duration::from_secs(11));
        assert!(read(&reader, &key.token(json!({}))).is_some());
    }

    #[test]
    fn keeps_serving_cached_keys_while_refreshes_fail_with_an_unbounded_max_stale() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup.reader().with_max_stale(Duration::MAX);
        let token = key.token(json!({"exp": NOW + 3_000_000}));
        assert!(read(&reader, &token).is_some());
        setup.http.fail(JWKS_URI, || HttpError::Timeout);
        setup.clock.advance(Duration::from_secs(30 * 86_400));
        assert!(read(&reader, &token).is_some());
    }
}

mod unavailable_key_material {
    use super::*;

    fn first_read(setup: &Setup) -> OAuth2Error {
        error(&setup.reader(), &Signer::es256("k1").token(json!({})))
    }

    #[test]
    fn reports_an_unreachable_or_failing_endpoint_as_temporarily_unavailable() {
        let setup = Setup::new(&[]);
        setup.http.fail(JWKS_URI, || HttpError::Timeout);
        let error = first_read(&setup);
        assert_eq!(error.code(), ErrorCode::TemporarilyUnavailable);
        assert_eq!(error.description(), Some("jwks request failed"));

        setup.http.serve(JWKS_URI, StatusCode::BAD_GATEWAY, "");
        let error = first_read(&setup);
        assert_eq!(error.code(), ErrorCode::TemporarilyUnavailable);
        assert_eq!(error.description(), Some("jwks request failed (HTTP 502)"));
    }

    #[test]
    fn reports_a_misconfigured_endpoint_as_server_error() {
        for (status, body, description) in [
            (StatusCode::NOT_FOUND, "", "jwks request failed (HTTP 404)"),
            (StatusCode::FOUND, "", "jwks request was redirected"),
            (StatusCode::OK, "null", "jwks response has no `keys` array"),
            (
                StatusCode::OK,
                r#"{"keys": {}}"#,
                "jwks response has no `keys` array",
            ),
            (StatusCode::OK, "<html>", "jwks response was not JSON"),
        ] {
            let setup = Setup::new(&[]);
            setup.http.serve(JWKS_URI, status, body);
            let error = first_read(&setup);
            assert_eq!(error.code(), ErrorCode::Server, "{description}");
            assert_eq!(error.description(), Some(description));
        }
    }

    #[test]
    fn does_not_retry_a_failed_fetch_within_the_minimum_interval() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        setup.http.fail(JWKS_URI, || HttpError::Timeout);
        let reader = setup.reader();
        assert_eq!(
            error(&reader, &key.token(json!({}))).code(),
            ErrorCode::TemporarilyUnavailable
        );
        setup.publish(&[&key]);
        let throttled = error(&reader, &key.token(json!({})));
        assert_eq!(throttled.description(), Some("jwks is unavailable"));
        assert_eq!(setup.http.hits(JWKS_URI), 1);
        setup.clock.advance(Duration::from_secs(30));
        assert!(read(&reader, &key.token(json!({}))).is_some());
    }

    #[test]
    fn sends_with_the_configured_limits() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        let reader = setup
            .reader()
            .with_timeout(Duration::from_secs(2))
            .with_max_response_bytes(NonZeroUsize::new(32).unwrap());
        let error = error(&reader, &key.token(json!({})));
        assert_eq!(error.description(), Some("jwks response exceeded 32 bytes"));
        assert_eq!(
            setup.http.limits.lock().unwrap()[0],
            HttpLimits::new(Duration::from_secs(2), 32)
        );
    }
}

mod discovery {
    use super::*;

    const AS_METADATA: &str = "https://auth.example.com/.well-known/oauth-authorization-server";
    const OIDC_METADATA: &str = "https://auth.example.com/.well-known/openid-configuration";

    #[test]
    fn discovers_the_jwks_uri_from_the_issuers_metadata_and_reuses_it() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        setup
            .http
            .json(AS_METADATA, json!({"issuer": ISSUER, "jwks_uri": JWKS_URI}));
        let reader = setup.discovering().with_min_fetch_interval(Duration::ZERO);
        assert!(read(&reader, &key.token(json!({}))).is_some());
        assert!(read(&reader, &Signer::es256("k9").token(json!({}))).is_none());
        assert_eq!(setup.http.hits(AS_METADATA), 1);
        assert_eq!(setup.http.hits(JWKS_URI), 2);
    }

    #[test]
    fn falls_back_to_openid_configuration() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[&key]);
        setup.http.json(
            OIDC_METADATA,
            json!({"issuer": ISSUER, "jwks_uri": JWKS_URI}),
        );
        assert!(read(&setup.discovering(), &key.token(json!({}))).is_some());
        assert_eq!(
            *setup.http.hits.lock().unwrap(),
            [AS_METADATA, OIDC_METADATA, JWKS_URI]
        );
    }

    #[test]
    fn inserts_the_well_known_segment_before_the_issuer_path_then_appends_it() {
        let issuer = "https://auth.example.com/tenant/";
        let setup = Setup::new(&[]);
        let reader = JwksTokenReader::<App, _, _>::new(issuer, [API], Mapper, setup.http.clone())
            .unwrap()
            .with_clock(setup.clock.clone());
        let _ = block_on(reader.get_token(&Signer::es256("k").token(json!({}))));
        assert_eq!(
            *setup.http.hits.lock().unwrap(),
            [
                "https://auth.example.com/.well-known/oauth-authorization-server/tenant",
                "https://auth.example.com/.well-known/openid-configuration/tenant",
                "https://auth.example.com/tenant/.well-known/openid-configuration",
            ]
        );
    }

    #[test]
    fn refuses_metadata_that_does_not_name_the_issuer_or_an_acceptable_jwks_uri() {
        for (metadata, description) in [
            (
                json!({"issuer": "https://evil.example.com", "jwks_uri": JWKS_URI}),
                "discovery metadata does not name the configured issuer",
            ),
            (
                json!({"issuer": ISSUER}),
                "discovery metadata has no `jwks_uri`",
            ),
            (
                json!({"issuer": ISSUER, "jwks_uri": "http://auth.example.com/jwks"}),
                "discovery metadata names a `jwks_uri` that is not https",
            ),
            (
                json!({"issuer": ISSUER, "jwks_uri": "not a url"}),
                "discovery metadata names a `jwks_uri` that is not https",
            ),
        ] {
            let setup = Setup::new(&[]);
            setup.http.json(AS_METADATA, metadata);
            let error = error(&setup.discovering(), &Signer::es256("k").token(json!({})));
            assert_eq!(error.code(), ErrorCode::Server);
            assert_eq!(error.description(), Some(description));
        }
    }

    #[test]
    fn accepts_an_http_jwks_uri_for_an_http_issuer() {
        let key = Signer::es256("k1");
        let setup = Setup::new(&[]);
        let issuer = "http://localhost:8080";
        setup.http.json(
            "http://localhost:8080/.well-known/oauth-authorization-server",
            json!({"issuer": issuer, "jwks_uri": "http://localhost:8080/jwks"}),
        );
        setup.http.json(
            "http://localhost:8080/jwks",
            json!({"keys": [key.public()]}),
        );
        let reader = JwksTokenReader::<App, _, _>::new(issuer, [API], Mapper, setup.http.clone())
            .unwrap()
            .with_clock(setup.clock.clone());
        assert!(read(&reader, &key.token(json!({"iss": issuer}))).is_some());
    }

    #[test]
    fn reports_the_document_error_over_another_urls_404() {
        let setup = Setup::new(&[]);
        setup
            .http
            .json(OIDC_METADATA, json!({"issuer": "https://evil.example.com"}));
        let error = error(&setup.discovering(), &Signer::es256("k").token(json!({})));
        assert_eq!(
            error.description(),
            Some("discovery metadata does not name the configured issuer")
        );
    }

    #[test]
    fn reports_a_transient_failure_over_a_later_permanent_one() {
        let setup = Setup::new(&[]);
        setup.http.fail(AS_METADATA, || HttpError::Timeout);
        setup
            .http
            .json(OIDC_METADATA, json!({"issuer": "https://evil.example.com"}));
        let error = error(&setup.discovering(), &Signer::es256("k").token(json!({})));
        assert_eq!(error.code(), ErrorCode::TemporarilyUnavailable);
        assert_eq!(error.description(), Some("discovery request failed"));
    }
}

mod configuration {
    use super::*;

    #[test]
    fn rejects_an_issuer_that_is_not_an_absolute_url_and_an_empty_audience() {
        let http = FakeHttp::default();
        for issuer in ["auth.example.com", "/auth", "mailto:a@example.com", ""] {
            let error =
                JwksTokenReader::<App, _, _>::new(issuer, [API], Mapper, http.clone()).unwrap_err();
            assert_eq!(
                error.description(),
                Some("`issuer` must be an absolute URL"),
                "{issuer}"
            );
        }
        let error = JwksTokenReader::<App, _, _>::new(ISSUER, Vec::<String>::new(), Mapper, http)
            .unwrap_err();
        assert_eq!(
            error.description(),
            Some("`audience` must name at least one value")
        );
    }

    #[test]
    fn rejects_an_algorithm_it_cannot_verify() {
        let reader = || {
            JwksTokenReader::<App, _, _>::new(ISSUER, [API], Mapper, FakeHttp::default()).unwrap()
        };
        for name in [
            "HS256", "none", "EdDSA", "Ed25519", "es256", "ES256K", "PS1",
        ] {
            let error = reader().with_algorithms([name]).unwrap_err();
            assert_eq!(
                error.description(),
                Some(format!("unsupported algorithm: {name}").as_str())
            );
        }
        assert!(
            reader()
                .with_algorithms(["ES256", "ES512", "PS384", "RS512", "ML-DSA-65"])
                .is_ok()
        );
        let debug = format!("{:?}", reader());
        assert!(debug.contains(ISSUER) && debug.contains("at+jwt"));
        assert_eq!(reader().issuer(), ISSUER);
    }
}

mod ml_dsa {
    use super::*;

    #[test]
    fn accepts_every_ml_dsa_level_by_default() {
        for algorithm in [
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
        ] {
            let key = Signer::new(algorithm, "pq");
            let setup = Setup::new(&[&key]);
            assert!(
                read(&setup.reader(), &key.token(json!({}))).is_some(),
                "{algorithm:?}"
            );
        }
    }

    #[test]
    fn honours_an_allowlist_that_names_or_leaves_out_ml_dsa() {
        let key = Signer::new(SignatureAlgorithm::MlDsa44, "pq");
        let setup = Setup::new(&[&key]);
        let only = setup.reader().with_algorithms(["ML-DSA-44"]).unwrap();
        assert!(read(&only, &key.token(json!({}))).is_some());
        let without = setup.reader().with_algorithms(["ES256"]).unwrap();
        assert!(read(&without, &key.token(json!({}))).is_none());
    }

    #[test]
    fn refuses_mismatched_levels_relabelled_tokens_and_akp_keys_without_an_alg() {
        let key = Signer::new(SignatureAlgorithm::MlDsa44, "pq");
        let setup = Setup::new(&[&key]);
        assert!(
            read(
                &setup.reader(),
                &key.token_with(json!({"alg": "ML-DSA-65"}), json!({}))
            )
            .is_none()
        );

        let ec = Signer::es256("pq");
        let setup = Setup::new(&[&ec]);
        assert!(
            read(
                &setup.reader(),
                &ec.token_with(json!({"alg": "ML-DSA-44"}), json!({}))
            )
            .is_none()
        );

        let setup = Setup::new(&[]);
        let mut public = key.public();
        public.as_object_mut().unwrap().remove("alg");
        setup.http.json(JWKS_URI, json!({"keys": [public]}));
        assert!(read(&setup.reader(), &key.token(json!({}))).is_none());
    }
}

#[cfg(feature = "aws-lc-rs")]
mod verify_only {
    use ::aws_lc_rs::rand::SystemRandom;
    use ::aws_lc_rs::rsa::{KeyPair as RsaKeyPair, KeySize};
    use ::aws_lc_rs::signature::{self as sig, EcdsaKeyPair, KeyPair as _};

    use super::*;

    fn ecdsa(
        algorithm: SignatureAlgorithm,
        signing: &'static sig::EcdsaSigningAlgorithm,
        coordinate: usize,
    ) -> Signer {
        let pair = EcdsaKeyPair::generate(signing).unwrap();
        let point = pair.public_key().as_ref();
        let jwk = json!({
            "kty": "EC",
            "crv": algorithm.curve().unwrap(),
            "x": base64url_encode(&point[1..=coordinate]),
            "y": base64url_encode(&point[coordinate + 1..]),
        });
        Signer::from_parts(
            algorithm,
            "third-party",
            jwk,
            Box::new(move |input| {
                pair.sign(&SystemRandom::new(), input)
                    .unwrap()
                    .as_ref()
                    .to_vec()
            }),
        )
    }

    fn rsa(algorithm: SignatureAlgorithm, encoding: &'static dyn sig::RsaEncoding) -> Signer {
        let pair = RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        let jwk = json!({
            "kty": "RSA",
            "n": base64url_encode(
                pair.public_key().modulus().big_endian_without_leading_zero()
            ),
            "e": base64url_encode(
                pair.public_key().exponent().big_endian_without_leading_zero()
            ),
        });
        Signer::from_parts(
            algorithm,
            "third-party",
            jwk,
            Box::new(move |input| {
                let mut signature = vec![0; pair.public_modulus_len()];
                pair.sign(encoding, &SystemRandom::new(), input, &mut signature)
                    .unwrap();
                signature
            }),
        )
    }

    fn third_party_signers() -> Vec<Signer> {
        use SignatureAlgorithm as A;
        vec![
            ecdsa(A::Es384, &sig::ECDSA_P384_SHA384_FIXED_SIGNING, 48),
            ecdsa(A::Es512, &sig::ECDSA_P521_SHA512_FIXED_SIGNING, 66),
            rsa(A::Rs384, &sig::RSA_PKCS1_SHA384),
            rsa(A::Rs512, &sig::RSA_PKCS1_SHA512),
            rsa(A::Ps256, &sig::RSA_PSS_SHA256),
            rsa(A::Ps384, &sig::RSA_PSS_SHA384),
            rsa(A::Ps512, &sig::RSA_PSS_SHA512),
        ]
    }

    #[test]
    fn accepts_every_algorithm_a_third_party_issuer_signs_by_default() {
        for key in third_party_signers() {
            let setup = Setup::new(&[&key]);
            assert!(
                read(&setup.reader(), &key.token(json!({}))).is_some(),
                "{:?}",
                key.algorithm
            );
            let without = setup.reader().with_algorithms(["ES256"]).unwrap();
            assert!(
                read(&without, &key.token(json!({}))).is_none(),
                "{:?}",
                key.algorithm
            );
        }
    }
}

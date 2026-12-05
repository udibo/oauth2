//! The resource server's token readers against tokens the TypeScript server
//! harness issues. Ignored by default: start the TypeScript harness
//! (`node conformance/harness.ts` in `typescript/`), set
//! `UDIBO_OAUTH2_TYPESCRIPT_SERVER` to the origin it prints, and run
//! `cargo test -p udibo-oauth2-conformance --test typescript_server -- --ignored`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use udibo_oauth2::OAuth2Types;
use udibo_oauth2::crypto::{base64url_decode, base64url_encode};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::{Client, IntrospectionResponse, User};
use udibo_oauth2::resource::{
    CombinedTokenReader, IntrospectionMapper, IntrospectionTokenReader, JwksTokenReader,
    JwtAccessTokenClaims, JwtAccessTokenMapper,
};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{TokenReader, async_trait};
use udibo_oauth2::transport::{HttpClient, HttpLimits, ReqwestHttpClient};
use url::Url;

const AUDIENCE: &str = "https://api.example/";
const OTHER_AUDIENCE: &str = "https://other.example/";
const DEFAULT_SEED: &str = include_str!("../../../../conformance/fixtures/seeds/default.json");

#[derive(Clone, Debug, PartialEq, Eq)]
struct ApiClient(String);

impl Client for ApiClient {
    fn id(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ApiUser(String);

impl User for ApiUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }
}

#[derive(Clone, Debug)]
struct Api;

impl OAuth2Types for Api {
    type Client = ApiClient;
    type User = ApiUser;
    type Scope = BasicScope;
}

struct Mapper;

#[async_trait]
impl JwtAccessTokenMapper<Api> for Mapper {
    async fn client(&self, claims: &JwtAccessTokenClaims) -> Result<ApiClient, ServiceError> {
        Ok(ApiClient(claims.client_id.clone()))
    }
}

#[async_trait]
impl IntrospectionMapper<Api> for Mapper {
    async fn client(&self, response: &IntrospectionResponse) -> Result<ApiClient, ServiceError> {
        Ok(ApiClient(response.client_id.clone().unwrap_or_default()))
    }
}

struct Server {
    origin: String,
    http: ReqwestHttpClient,
}

impl Server {
    async fn reset() -> Self {
        let origin = std::env::var("UDIBO_OAUTH2_TYPESCRIPT_SERVER")
            .expect("set UDIBO_OAUTH2_TYPESCRIPT_SERVER to the TypeScript harness origin");
        let origin = origin.trim_end_matches('/').to_owned();
        let http = ReqwestHttpClient::builder()
            .allow_private_network(true)
            .build()
            .unwrap();
        let server = Self { origin, http };
        let mut seed: Value = serde_json::from_str(DEFAULT_SEED).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        seed["clock"] = json!(now.as_secs());
        seed["options"] = json!({ "resource_indicators": [AUDIENCE, OTHER_AUDIENCE] });
        seed["clients"] = json!([
            {
                "id": "jwt-service", "secret": "jwt-secret",
                "grant_types": ["client_credentials"],
                "token_endpoint_auth_method": "client_secret_basic",
                "access_token_format": "jwt",
            },
            {
                "id": "opaque-service", "secret": "opaque-secret",
                "grant_types": ["client_credentials"],
                "token_endpoint_auth_method": "client_secret_basic",
            },
        ]);
        let (status, body) = server
            .send(
                Method::POST,
                "/__conformance/reset",
                "application/json",
                None,
                seed.to_string(),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "reset failed: {body}");
        server
    }

    fn url(&self, path: &str) -> Url {
        Url::parse(&format!("{}{path}", self.origin)).unwrap()
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        content_type: &str,
        basic: Option<(&str, &str)>,
        body: String,
    ) -> (StatusCode, Value) {
        let mut request = http::Request::builder()
            .method(method)
            .uri(self.url(path).as_str())
            .header(CONTENT_TYPE, content_type);
        if let Some((id, secret)) = basic {
            let credentials = STANDARD.encode(format!("{id}:{secret}"));
            request = request.header(AUTHORIZATION, format!("Basic {credentials}"));
        }
        let response = self
            .http
            .send(
                request.body(Bytes::from(body)).unwrap(),
                HttpLimits::new(Duration::from_secs(10), 1 << 20),
            )
            .await
            .unwrap();
        let value = serde_json::from_slice(response.body()).unwrap_or(Value::Null);
        (response.status(), value)
    }

    async fn client_credentials(
        &self,
        id: &str,
        secret: &str,
        scope: &str,
        resource: &str,
    ) -> String {
        let (status, body) = self
            .send(
                Method::POST,
                "/token",
                "application/x-www-form-urlencoded",
                Some((id, secret)),
                format!(
                    "grant_type=client_credentials&scope={scope}&resource={}",
                    url::form_urlencoded::byte_serialize(resource.as_bytes()).collect::<String>()
                ),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "token request failed: {body}");
        body["access_token"].as_str().unwrap().to_owned()
    }

    async fn revoke(&self, id: &str, secret: &str, token: &str) {
        let (status, body) = self
            .send(
                Method::POST,
                "/revoke",
                "application/x-www-form-urlencoded",
                Some((id, secret)),
                format!("token={token}"),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "revocation failed: {body}");
    }

    fn jwks_reader(&self) -> JwksTokenReader<Api, Mapper, ReqwestHttpClient> {
        JwksTokenReader::new(self.origin.clone(), [AUDIENCE], Mapper, self.http.clone()).unwrap()
    }

    fn introspection_reader(&self) -> IntrospectionTokenReader<Api, Mapper, ReqwestHttpClient> {
        IntrospectionTokenReader::new(
            self.url("/introspect"),
            "opaque-service",
            "opaque-secret",
            Mapper,
            self.http.clone(),
        )
    }
}

/// Every test resets the one TypeScript server, so they take turns.
static SERVER_TURN: Mutex<()> = Mutex::new(());

fn block_on<F: Future>(future: F) -> F::Output {
    let _turn = SERVER_TURN.lock().unwrap_or_else(PoisonError::into_inner);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn scope_of(token: &udibo_oauth2::models::Token<Api>) -> Option<String> {
    token.scope.as_ref().map(ToString::to_string)
}

#[test]
#[ignore = "needs the TypeScript server harness; see the module docs"]
fn jwks_reader_accepts_a_typescript_jwt_access_token() {
    block_on(async {
        let server = Server::reset().await;
        let token = server
            .client_credentials("jwt-service", "jwt-secret", "read", AUDIENCE)
            .await;
        let read = server
            .jwks_reader()
            .get_token(&token)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(read.client, ApiClient("jwt-service".to_owned()));
        assert_eq!(read.user, None);
        assert_eq!(scope_of(&read).as_deref(), Some("read"));
        assert!(read.access_token_expires_at.unwrap() > SystemTime::now());
    });
}

#[test]
#[ignore = "needs the TypeScript server harness; see the module docs"]
fn jwks_reader_refuses_a_tampered_typescript_jwt() {
    block_on(async {
        let server = Server::reset().await;
        let token = server
            .client_credentials("jwt-service", "jwt-secret", "read", AUDIENCE)
            .await;
        let mut parts: Vec<String> = token.split('.').map(str::to_owned).collect();
        let mut claims: Value =
            serde_json::from_slice(&base64url_decode(&parts[1]).unwrap()).unwrap();
        claims["scope"] = json!("read write");
        parts[1] = base64url_encode(claims.to_string().as_bytes());
        let tampered = parts.join(".");
        let read = server.jwks_reader().get_token(&tampered).await;
        assert!(
            matches!(read, Ok(None) | Err(_)),
            "tampered token read: {read:?}"
        );
    });
}

#[test]
#[ignore = "needs the TypeScript server harness; see the module docs"]
fn jwks_reader_refuses_a_jwt_for_another_audience() {
    block_on(async {
        let server = Server::reset().await;
        let token = server
            .client_credentials("jwt-service", "jwt-secret", "read", OTHER_AUDIENCE)
            .await;
        let read = server.jwks_reader().get_token(&token).await;
        assert!(
            matches!(read, Ok(None) | Err(_)),
            "token for another audience read: {read:?}"
        );
    });
}

#[test]
#[ignore = "needs the TypeScript server harness; see the module docs"]
fn introspection_reader_accepts_then_refuses_a_revoked_opaque_token() {
    block_on(async {
        let server = Server::reset().await;
        let token = server
            .client_credentials("opaque-service", "opaque-secret", "read write", AUDIENCE)
            .await;
        let reader = server.introspection_reader();
        let read = reader.get_token(&token).await.unwrap().unwrap();
        assert_eq!(read.client, ApiClient("opaque-service".to_owned()));
        assert_eq!(scope_of(&read).as_deref(), Some("read write"));
        assert!(read.access_token_expires_at.unwrap() > SystemTime::now());

        server
            .revoke("opaque-service", "opaque-secret", &token)
            .await;
        assert!(reader.get_token(&token).await.unwrap().is_none());
    });
}

#[test]
#[ignore = "needs the TypeScript server harness; see the module docs"]
fn combined_reader_routes_jwt_and_opaque_typescript_tokens() {
    block_on(async {
        let server = Server::reset().await;
        let jwt = server
            .client_credentials("jwt-service", "jwt-secret", "read", AUDIENCE)
            .await;
        let opaque = server
            .client_credentials("opaque-service", "opaque-secret", "write", AUDIENCE)
            .await;
        let reader = CombinedTokenReader::new(server.jwks_reader(), server.introspection_reader());
        let from_jwt: Option<udibo_oauth2::models::Token<Api>> =
            reader.get_token(&jwt).await.unwrap();
        assert_eq!(
            from_jwt.unwrap().client,
            ApiClient("jwt-service".to_owned())
        );
        let from_opaque = reader.get_token(&opaque).await.unwrap().unwrap();
        assert_eq!(from_opaque.client, ApiClient("opaque-service".to_owned()));
        assert!(
            reader
                .get_token("not-a-real-token")
                .await
                .unwrap()
                .is_none()
        );
    });
}

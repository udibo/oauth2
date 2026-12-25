//! A scripted [`HttpClient`] for the connector tests.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use serde_json::Value;
use udibo_oauth2::crypto::base64url_encode;
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};

/// A request the fake received.
#[derive(Clone, Debug)]
pub(crate) struct Sent {
    pub(crate) method: Method,
    pub(crate) url: String,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Bytes,
    pub(crate) limits: HttpLimits,
}

impl Sent {
    pub(crate) fn path(&self) -> String {
        url::Url::parse(&self.url)
            .map(|url| url.path().to_owned())
            .unwrap_or_default()
    }

    pub(crate) fn form(&self, name: &str) -> Option<String> {
        url::form_urlencoded::parse(&self.body)
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    }

    pub(crate) fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    }
}

type Handler = Box<dyn Fn(&Sent) -> Result<Response<Bytes>, HttpError> + Send + Sync>;

/// Answers each request with `handler`, refusing a body over the request's
/// `max_response_bytes` as a real client must.
pub(crate) struct FakeHttp {
    handler: Handler,
    sent: Mutex<Vec<Sent>>,
}

impl FakeHttp {
    pub(crate) fn new(
        handler: impl Fn(&Sent) -> Result<Response<Bytes>, HttpError> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            handler: Box::new(handler),
            sent: Mutex::default(),
        })
    }

    pub(crate) fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().clone()
    }

    pub(crate) fn hits(&self, path: &str) -> usize {
        self.sent()
            .iter()
            .filter(|sent| sent.path() == path)
            .count()
    }
}

#[async_trait::async_trait]
impl HttpClient for FakeHttp {
    async fn send(
        &self,
        request: Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<Response<Bytes>, HttpError> {
        let (parts, body) = request.into_parts();
        let sent = Sent {
            method: parts.method,
            url: parts.uri.to_string(),
            headers: parts.headers,
            body,
            limits,
        };
        self.sent.lock().unwrap().push(sent.clone());
        let response = (self.handler)(&sent)?;
        if response.body().len() > limits.max_response_bytes {
            return Err(HttpError::ResponseTooLarge {
                limit: limits.max_response_bytes,
            });
        }
        Ok(response)
    }
}

/// A response with `status`, `content-type` and `body`.
pub(crate) fn respond(
    status: u16,
    content_type: Option<&str>,
    body: impl Into<Bytes>,
) -> Result<Response<Bytes>, HttpError> {
    let mut response = Response::new(body.into());
    *response.status_mut() = StatusCode::from_u16(status).unwrap();
    if let Some(content_type) = content_type {
        response
            .headers_mut()
            .insert("content-type", content_type.parse().unwrap());
    }
    Ok(response)
}

/// A JSON response.
pub(crate) fn json(status: u16, value: &Value) -> Result<Response<Bytes>, HttpError> {
    respond(status, Some("application/json"), value.to_string())
}

/// A 404 for a path the test does not expect.
pub(crate) fn not_found() -> Result<Response<Bytes>, HttpError> {
    respond(404, Some("text/plain"), "unexpected")
}

/// The `kid` of [`test_jwks`]'s key.
pub(crate) const TEST_KID: &str = "test-key";

fn test_signing_key() -> &'static udibo_oauth2::authorization::signing_keys::SigningKey {
    use udibo_oauth2::authorization::signing_keys::SigningKey;
    use udibo_oauth2::models::SigningAlgorithm;
    static KEY: std::sync::OnceLock<SigningKey> = std::sync::OnceLock::new();
    KEY.get_or_init(|| SigningKey::generate(SigningAlgorithm::Es256).unwrap())
}

/// A JWKS publishing the key [`sign_test_id_token`] signs with.
pub(crate) fn test_jwks() -> Value {
    let mut jwk = test_signing_key().public_jwk().clone();
    jwk.insert("kid".into(), Value::from(TEST_KID));
    serde_json::json!({ "keys": [Value::Object(jwk)] })
}

/// `claims` as an ES256 ID token signed by [`test_jwks`]'s key.
pub(crate) fn sign_test_id_token(claims: &Value) -> String {
    let mut header = serde_json::Map::new();
    header.insert("alg".into(), Value::from("ES256"));
    header.insert("kid".into(), Value::from(TEST_KID));
    test_signing_key().sign_jwt(claims, &header).unwrap()
}

/// `value` as one base64url segment of a JWS.
pub(crate) fn segment(value: &Value) -> String {
    base64url_encode(value.to_string().as_bytes())
}

pub(crate) fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

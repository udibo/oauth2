//! A scripted [`HttpClient`] for the connector tests.

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use serde_json::Value;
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

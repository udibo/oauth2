#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures_executor::block_on;
use http::StatusCode;
use serde_json::json;

use super::*;
use crate::transport::{HttpError, HttpLimits};

const ENDPOINT: &str = "https://tenant.example.com/api/check";

type Answer = Box<dyn Fn() -> Result<http::Response<Bytes>, HttpError> + Send + Sync>;

struct FakeHttp {
    answer: Answer,
    sent: Mutex<Vec<(http::Request<Bytes>, HttpLimits)>>,
}

impl FakeHttp {
    fn answering(
        answer: impl Fn() -> Result<http::Response<Bytes>, HttpError> + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            answer: Box::new(answer),
            sent: Mutex::default(),
        })
    }

    fn status(status: StatusCode, body: Value) -> Arc<Self> {
        let body = Bytes::from(body.to_string());
        Self::answering(move || {
            Ok(http::Response::builder()
                .status(status)
                .body(body.clone())
                .unwrap())
        })
    }

    fn json(body: Value) -> Arc<Self> {
        Self::status(StatusCode::OK, body)
    }

    fn last(&self) -> (http::Request<Bytes>, HttpLimits) {
        self.sent.lock().unwrap().last().cloned().unwrap()
    }
}

#[async_trait]
impl HttpClient for FakeHttp {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        self.sent.lock().unwrap().push((request, limits));
        (self.answer)()
    }
}

fn org_options() -> CheckPermissionsOptions {
    CheckPermissionsOptions::new(ENDPOINT, "token-1", ["posts:write", "posts:delete"])
        .with_resource(CheckResource::organization("org-2"))
}

fn org_answer() -> Value {
    json!({
        "subject": "user-1",
        "resource": { "type": "organization", "id": "org-2" },
        "results": { "posts:write": true, "posts:delete": false },
    })
}

#[test]
fn preserves_check_refusal() {
    let http = FakeHttp::answering(|| {
        Ok(http::Response::builder()
            .status(429)
            .header("Retry-After", "12")
            .body(Bytes::from_static(br#"{"error":"rate_limited"}"#))
            .unwrap())
    });
    let err = block_on(check_permissions(http.as_ref(), &org_options())).unwrap_err();
    assert_eq!(err.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err.upstream_code(), Some("rate_limited"));
    assert_eq!(err.retry_after_seconds(), Some(12));
}

#[test]
fn posts_the_callers_question_with_their_bearer_token() {
    let http = FakeHttp::json(org_answer());
    let result = block_on(check_permissions(http.as_ref(), &org_options())).unwrap();
    assert_eq!(
        result,
        CheckPermissionsResult {
            subject: "user-1".to_owned(),
            resource: Some(CheckResource::organization("org-2")),
            results: BTreeMap::from([
                ("posts:delete".to_owned(), false),
                ("posts:write".to_owned(), true),
            ]),
        }
    );
    let (request, limits) = http.last();
    assert_eq!(request.method(), Method::POST);
    assert_eq!(request.uri(), ENDPOINT);
    assert_eq!(request.headers()[AUTHORIZATION], "Bearer token-1");
    assert_eq!(request.headers()[CONTENT_TYPE], "application/json");
    assert_eq!(
        serde_json::from_slice::<Value>(request.body()).unwrap(),
        json!({
            "permissions": ["posts:write", "posts:delete"],
            "resource": { "type": "organization", "id": "org-2" },
        })
    );
    assert_eq!(limits, super::super::http::limits());
}

#[test]
fn omits_resource_for_the_credentials_own_scope() {
    let http = FakeHttp::json(json!({
        "subject": "user-1",
        "resource": null,
        "results": { "posts:write": true, "unasked": true },
    }));
    let options = CheckPermissionsOptions::new(ENDPOINT, "token-1", ["posts:write"]);
    let result = block_on(check_permissions(http.as_ref(), &options)).unwrap();
    assert_eq!(result.resource, None);
    assert_eq!(
        result.results,
        BTreeMap::from([("posts:write".to_owned(), true)]),
        "only asked permissions are reported"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(http.last().0.body()).unwrap(),
        json!({ "permissions": ["posts:write"] })
    );
}

fn failure(http: &Arc<FakeHttp>, options: &CheckPermissionsOptions) -> OAuth2Error {
    block_on(check_permissions(http.as_ref(), options)).unwrap_err()
}

#[test]
fn reports_an_unreachable_or_failing_endpoint_as_temporarily_unavailable() {
    for http in [
        FakeHttp::answering(|| Err(HttpError::Timeout)),
        FakeHttp::answering(|| Err(HttpError::transport(std::io::Error::other("dns failure")))),
        FakeHttp::status(StatusCode::BAD_GATEWAY, json!({})),
    ] {
        let error = failure(&http, &org_options());
        assert_eq!(error.code(), ErrorCode::TemporarilyUnavailable, "{error}");
        assert!(error.is_upstream());
    }
}

#[test]
fn reports_a_refused_request_or_redirect_as_a_server_error() {
    let redirect = FakeHttp::answering(|| {
        Ok(http::Response::builder()
            .status(StatusCode::FOUND)
            .header("location", "https://evil.test/")
            .body(Bytes::new())
            .unwrap())
    });
    for http in [
        FakeHttp::status(StatusCode::NOT_FOUND, json!({ "error": "not_found" })),
        redirect,
        FakeHttp::answering(|| Err(HttpError::ResponseTooLarge { limit: 65_536 })),
    ] {
        let error = failure(&http, &org_options());
        assert_eq!(error.code(), ErrorCode::Server, "{error}");
        assert!(error.is_upstream());
    }
}

#[test]
fn refuses_an_answer_that_is_not_the_contracts_shape() {
    let cases = [
        json!(["not", "an", "object"]),
        json!({ "resource": { "type": "organization", "id": "org-2" }, "results": {} }),
        json!({ "subject": "user-1", "resource": null, "results": { "posts:write": true, "posts:delete": true } }),
        json!({ "subject": "user-1", "resource": { "type": "organization", "id": "org-3" }, "results": { "posts:write": true, "posts:delete": true } }),
        json!({ "subject": "user-1", "resource": { "type": "organization", "id": "org-2" }, "results": { "posts:write": true } }),
        json!({ "subject": "user-1", "resource": { "type": "organization", "id": "org-2" }, "results": { "posts:write": "yes", "posts:delete": false } }),
    ];
    for body in cases {
        let error = failure(&FakeHttp::json(body.clone()), &org_options());
        assert_eq!(error.code(), ErrorCode::Server, "{body}");
    }
    let not_json = FakeHttp::answering(|| {
        Ok(http::Response::builder()
            .status(StatusCode::OK)
            .body(Bytes::from_static(b"<html>"))
            .unwrap())
    });
    assert_eq!(failure(&not_json, &org_options()).code(), ErrorCode::Server);
}

#[test]
fn refuses_options_it_cannot_send_without_calling_the_endpoint() {
    let http = FakeHttp::json(org_answer());
    let empty: [&str; 0] = [];
    for options in [
        CheckPermissionsOptions::new(ENDPOINT, "token-1", empty),
        CheckPermissionsOptions::new(ENDPOINT, "token-1", [""]),
        CheckPermissionsOptions::new(ENDPOINT, "", ["posts:write"]),
        CheckPermissionsOptions::new(ENDPOINT, "token-1", ["posts:write"])
            .with_resource(CheckResource::new("", "x")),
        CheckPermissionsOptions::new(
            "http://tenant.example.com/api/check",
            "token-1",
            ["posts:write"],
        ),
        CheckPermissionsOptions::new("not a url", "token-1", ["posts:write"]),
    ] {
        let error = failure(&http, &options);
        assert_eq!(error.code(), ErrorCode::InvalidRequest, "{options:?}");
    }
    assert!(http.sent.lock().unwrap().is_empty());
}

#[test]
fn accepts_plain_http_on_loopback_or_when_allowed() {
    let answer =
        json!({ "subject": "user-1", "resource": null, "results": { "posts:write": true } });
    for options in [
        CheckPermissionsOptions::new(
            "http://127.0.0.1:9000/api/check",
            "token-1",
            ["posts:write"],
        ),
        CheckPermissionsOptions::new("http://tenant:9000/api/check", "token-1", ["posts:write"])
            .with_allow_insecure_endpoint(true),
    ] {
        let http = FakeHttp::json(answer.clone());
        assert!(block_on(check_permissions(http.as_ref(), &options)).is_ok());
    }
}

#[test]
fn keeps_the_access_token_out_of_debug_output() {
    assert!(!format!("{:?}", org_options()).contains("token-1"));
}

#[test]
fn reports_a_rejected_token_or_missing_permission_to_check_as_a_server_error() {
    for (status, error) in [
        (StatusCode::UNAUTHORIZED, "invalid_token"),
        (StatusCode::FORBIDDEN, "insufficient_scope"),
    ] {
        let error = failure(
            &FakeHttp::status(status, json!({ "error": error })),
            &org_options(),
        );
        assert_eq!(error.code(), ErrorCode::Server, "{status}");
        assert_eq!(error.status(), status);
        assert!(error.is_upstream());
    }
}

#[test]
fn refuses_an_answer_scoped_to_a_resource_when_none_was_asked() {
    let http = FakeHttp::json(json!({
        "subject": "user-1",
        "resource": { "type": "organization", "id": "org-2" },
        "results": { "posts:write": true },
    }));
    let options = CheckPermissionsOptions::new(ENDPOINT, "token-1", ["posts:write"]);
    assert_eq!(failure(&http, &options).code(), ErrorCode::Server);
}

#[test]
fn refuses_a_token_that_cannot_be_a_header_without_echoing_it() {
    let http = FakeHttp::json(org_answer());
    let options = CheckPermissionsOptions::new(ENDPOINT, "secret\ninjected", ["posts:write"]);
    let error = failure(&http, &options);
    assert!(!format!("{error}").contains("secret"), "{error}");
    assert!(!format!("{error:?}").contains("secret"), "{error:?}");
    assert!(http.sent.lock().unwrap().is_empty());
}

#[test]
fn marks_the_bearer_header_sensitive() {
    let http = FakeHttp::json(org_answer());
    block_on(check_permissions(http.as_ref(), &org_options())).unwrap();
    assert!(http.last().0.headers()[AUTHORIZATION].is_sensitive());
}

#[test]
fn allows_only_asked_permissions_the_caller_holds() {
    let http = FakeHttp::json(org_answer());
    let result = block_on(check_permissions(http.as_ref(), &org_options())).unwrap();
    assert!(result.allows("posts:write"));
    assert!(!result.allows("posts:delete"));
    assert!(!result.allows("posts:writ"));
}

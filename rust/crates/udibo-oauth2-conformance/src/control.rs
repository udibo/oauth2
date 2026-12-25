//! What the harnesses share to read control requests and answer them.

use axum::body::{Body, to_bytes};
use axum::response::{IntoResponse as _, Response};
use http::StatusCode;
use serde_json::Value;

pub(crate) const MAX_CONTROL_BODY_BYTES: usize = 1 << 20;

pub(crate) fn json_response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(http::header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// The JSON body of a control request, or `null` when it is empty or not
/// readable as JSON.
pub(crate) async fn read_json(body: Body) -> Value {
    match to_bytes(body, MAX_CONTROL_BODY_BYTES).await {
        Ok(bytes) if bytes.is_empty() => Value::Null,
        Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        Err(_) => Value::Null,
    }
}

//! Moving requests and responses between axum and the framework's
//! [`Request`] and [`Response`].

use axum::body::Body;
use axum::extract::OriginalUri;
use http::StatusCode;
use http_body_util::{BodyExt as _, LengthLimitError, Limited};
use udibo_oauth2::authority::check_request_authority;
use udibo_oauth2::error::{ErrorCode, OAuth2Error, error_response};
use udibo_oauth2::{Request, Response};

/// Reads `request` into a framework request, keeping its head (extensions
/// included, and the URI as the client sent it, before any
/// [`Router::nest`](axum::Router::nest) stripped a prefix) and at most `max_body_bytes + 1` body bytes, so the server's own
/// size check answers a body one byte over. A larger body, or one whose
/// target disagrees with its `Host`, is answered here.
pub(crate) async fn read_request(
    request: axum::extract::Request,
    max_body_bytes: usize,
) -> Result<Request, Box<axum::response::Response>> {
    let (mut parts, body) = request.into_parts();
    if let Some(OriginalUri(uri)) = parts.extensions.get::<OriginalUri>() {
        parts.uri = uri.clone();
    }
    if let Err(error) = check_request_authority(&parts) {
        return Err(Box::new(into_axum(error_response(&error))));
    }
    let limit = max_body_bytes.saturating_add(1);
    match Limited::new(body, limit).collect().await {
        Ok(collected) => Ok(Request::from_parts(parts, collected.to_bytes())),
        Err(error) => {
            let error = if error.is::<LengthLimitError>() {
                OAuth2Error::new(
                    ErrorCode::InvalidRequest,
                    format!("request body exceeds {max_body_bytes} bytes"),
                )
                .with_status(StatusCode::PAYLOAD_TOO_LARGE)
            } else {
                OAuth2Error::new(ErrorCode::InvalidRequest, "could not read the request body")
            };
            Err(Box::new(into_axum(error_response(&error))))
        }
    }
}

/// The framework response as an axum response.
pub(crate) fn into_axum(response: Response) -> axum::response::Response {
    response.map(Body::from)
}

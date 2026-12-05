//! Moving requests and responses between axum and the framework's
//! [`Request`] and [`Response`].

use axum::body::Body;
use axum::extract::OriginalUri;
use udibo_oauth2::Response;
use udibo_oauth2::authority::check_request_authority;
use udibo_oauth2::error::error_response;
#[cfg(feature = "authorization")]
use {
    http::StatusCode,
    http_body_util::{BodyExt as _, LengthLimitError, Limited},
    udibo_oauth2::Request,
    udibo_oauth2::error::{ErrorCode, OAuth2Error},
};

/// Reads `request` into a framework request, keeping its head (extensions
/// included, and the URI as the client sent it, before any
/// [`Router::nest`](axum::Router::nest) stripped a prefix) and at most `max_body_bytes + 1` body bytes, so the server's own
/// size check answers a body one byte over. A larger body, or one whose
/// target disagrees with its `Host`, is answered here.
#[cfg(feature = "authorization")]
pub(crate) async fn read_request(
    request: axum::extract::Request,
    max_body_bytes: usize,
) -> Result<Request, Box<axum::response::Response>> {
    let (mut parts, body) = request.into_parts();
    restore_target(&mut parts)?;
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

/// Puts back the URI the client sent, before any
/// [`Router::nest`](axum::Router::nest) stripped a prefix, and answers a
/// target that names another host than the `Host` header.
pub(crate) fn restore_target(
    parts: &mut http::request::Parts,
) -> Result<(), Box<axum::response::Response>> {
    if let Some(OriginalUri(uri)) = parts.extensions.get::<OriginalUri>() {
        parts.uri = uri.clone();
    }
    check_request_authority(parts).map_err(|error| Box::new(into_axum(error_response(&error))))
}

/// The framework response as an axum response.
pub(crate) fn into_axum(response: Response) -> axum::response::Response {
    response.map(Body::from)
}

/// Whether the request's `Content-Length` declares more than `max` bytes,
/// which the receiver refuses from the header alone.
#[cfg(any(feature = "bff", feature = "identity"))]
pub(crate) fn declares_more_than(parts: &http::request::Parts, max: usize) -> bool {
    parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|length| usize::try_from(length).map_or(true, |length| length > max))
}

/// Reads at most `cap` bytes of `body`, stopping there.
#[cfg(any(feature = "bff", feature = "identity"))]
pub(crate) async fn read_capped(mut body: Body, cap: usize) -> Result<bytes::Bytes, ()> {
    use http_body_util::BodyExt as _;

    let mut read = bytes::BytesMut::new();
    while read.len() < cap {
        let Some(frame) = body.frame().await else {
            break;
        };
        let frame = frame.map_err(drop)?;
        if let Ok(data) = frame.into_data() {
            let room = cap.saturating_sub(read.len());
            read.extend_from_slice(data.get(..room.min(data.len())).unwrap_or(&data));
        }
    }
    Ok(read.freeze())
}

#[cfg(all(test, any(feature = "bff", feature = "identity")))]
mod tests {
    use std::convert::Infallible;

    use bytes::Bytes;

    use super::*;

    #[test]
    fn stops_reading_a_body_that_never_ends_at_the_cap() {
        let endless = futures_util::stream::repeat(Ok::<_, Infallible>(Bytes::from_static(b"abc")));
        let read = futures_executor::block_on(read_capped(Body::from_stream(endless), 7));
        assert_eq!(read.unwrap(), "abcabca");
    }

    #[test]
    fn reads_a_shorter_body_whole() {
        let read = futures_executor::block_on(read_capped(Body::from("abc"), 7));
        assert_eq!(read.unwrap(), "abc");
    }
}

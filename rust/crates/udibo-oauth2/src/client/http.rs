//! The guarded request and response path the client's calls to an
//! authorization server share: deadline, redirect refusal, bounded read,
//! JSON validation, and RFC 6749 section 5.2 error mapping.

use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use serde_json::{Map, Value};

use crate::error::{ErrorCode, OAuth2Error};
use crate::transport::{HttpClient, HttpError, HttpLimits};

/// Response bytes accepted from an endpoint before the call is refused.
pub(crate) const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Wall-clock budget for one call, covering the connect and the body read.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// An error the client raises, marked [`is_upstream`](OAuth2Error::is_upstream)
/// so a store or hook that returns it with `?` cannot relay it to our own
/// caller. Every `OAuth2Error` the client module builds goes through here.
pub(crate) fn client_error(
    code: ErrorCode,
    description: impl Into<std::borrow::Cow<'static, str>>,
) -> OAuth2Error {
    OAuth2Error::new(code, description).into_upstream()
}

/// Characters of remote-supplied text kept in an error message.
const PROVIDER_TEXT_MAX_CHARS: usize = 200;

pub(crate) fn limits() -> HttpLimits {
    HttpLimits::new(REQUEST_TIMEOUT, MAX_RESPONSE_BYTES)
}

/// Sends one request, refusing a `3xx`: the request may carry a credential
/// that must not reach the host a `Location` names.
pub(crate) async fn send_guarded(
    http: &dyn HttpClient,
    request: Request<Bytes>,
    what: &str,
) -> Result<Response<Bytes>, OAuth2Error> {
    let response = send(http, request, what).await?;
    if response.status().is_redirection() {
        return Err(client_error(
            ErrorCode::Server,
            format!(
                "the {what} answered with a redirect (HTTP {}), which this client refuses to \
                 follow: replaying the request to another host would leak the credentials it \
                 carries",
                response.status().as_u16()
            ),
        ));
    }
    Ok(response)
}

/// Sends one request and returns whatever status it answers with.
pub(crate) async fn send(
    http: &dyn HttpClient,
    request: Request<Bytes>,
    what: &str,
) -> Result<Response<Bytes>, OAuth2Error> {
    send_within(http, request, limits(), what).await
}

/// Sends one request within `limits`, whatever status it answers with.
pub(crate) async fn send_within(
    http: &dyn HttpClient,
    request: Request<Bytes>,
    limits: HttpLimits,
    what: &str,
) -> Result<Response<Bytes>, OAuth2Error> {
    http.send(request, limits)
        .await
        .map_err(|error| transport_error(error, what))
}

fn transport_error(error: HttpError, what: &str) -> OAuth2Error {
    match error {
        HttpError::ResponseTooLarge { limit } => client_error(
            ErrorCode::Server,
            format!(
                "the {what} response exceeded {limit} bytes; refusing to parse a response this \
                 large"
            ),
        )
        .with_source(error),
        HttpError::Refused { .. } => client_error(
            ErrorCode::Server,
            format!("the request to the {what} was refused ({error})"),
        )
        .with_source(error),
        HttpError::Timeout => client_error(
            ErrorCode::TemporarilyUnavailable,
            format!("could not reach the {what} (timed out)"),
        )
        .with_source(error),
        _ => client_error(
            ErrorCode::TemporarilyUnavailable,
            format!(
                "could not reach the {what} ({})",
                sanitize_provider_text(&error.to_string())
            ),
        )
        .with_source(error),
    }
}

/// Reads a response as a JSON object. A non-OK status becomes the error its
/// body names, or a `server_error` carrying the status when it names none.
pub(crate) fn receive_json(
    response: &Response<Bytes>,
    what: &str,
) -> Result<Map<String, Value>, OAuth2Error> {
    let body = response.body();
    if !response.status().is_success() {
        return Err(error_from_response(response, what));
    }
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(client_error(
            ErrorCode::Server,
            format!(
                "the {what} response exceeded {MAX_RESPONSE_BYTES} bytes; refusing to parse a \
                 response this large"
            ),
        ));
    }
    let parsed: Value = serde_json::from_slice(body).map_err(|error| {
        client_error(
            ErrorCode::Server,
            format!(
                "the {what} returned {} that was not valid JSON",
                describe_media_type(response)
            ),
        )
        .with_source(error)
    })?;
    match parsed {
        Value::Object(object) => Ok(object),
        other => Err(client_error(
            ErrorCode::Server,
            format!(
                "the {what} returned {} where a JSON object was required",
                describe_json_value(&other)
            ),
        )),
    }
}

/// The error a non-OK response's body names, for endpoints whose success
/// carries no JSON.
pub(crate) fn error_from_response(response: &Response<Bytes>, what: &str) -> OAuth2Error {
    let status = response.status();
    let body = response.body();
    let reported = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| reported_error(&value))
        .or_else(|| scan_error_code(&String::from_utf8_lossy(body)));
    match reported {
        Some(reported) => build_error(&reported, Some(status)),
        None => {
            let error = client_error(
                ErrorCode::Server,
                format!("{what}: HTTP {}", status.as_u16()),
            );
            if status.is_client_error() || status.is_server_error() {
                error.with_status(status)
            } else {
                error
            }
        }
    }
}

/// Refuses a `2xx` token response that reports an error, carries no
/// non-empty `access_token` (RFC 6749 section 5.2), or has a member of the
/// wrong shape (section 5.1): a `scope` that is not a string, an empty or
/// non-string `refresh_token`, or an `expires_in` that is not a non-negative
/// integer. The caller verifies any `id_token`, empty or not.
pub(crate) fn assert_token_response(
    body: &Map<String, Value>,
    what: &str,
) -> Result<(), OAuth2Error> {
    assert_field(body, "access_token", what)?;
    let non_empty = |value: &Value| value.as_str().is_some_and(|text| !text.is_empty());
    let invalid = [
        (
            "token_type",
            body.get("token_type").is_some_and(|value| {
                !value.as_str().is_some_and(|kind| {
                    kind.eq_ignore_ascii_case("bearer") || kind.eq_ignore_ascii_case("dpop")
                })
            }),
        ),
        (
            "refresh_token",
            body.get("refresh_token")
                .is_some_and(|value| !non_empty(value)),
        ),
        (
            "scope",
            body.get("scope").is_some_and(|value| !value.is_string()),
        ),
        (
            "expires_in",
            body.get("expires_in")
                .is_some_and(|value| value.as_u64().is_none()),
        ),
    ];
    match invalid.into_iter().find(|(_, invalid)| *invalid) {
        Some((field, _)) => Err(client_error(
            ErrorCode::Server,
            format!("the {what} returned an invalid \"{field}\""),
        )),
        None => Ok(()),
    }
}

/// Requires a non-empty string `field` on a `2xx` body, and refuses a body
/// that reports an error alongside its `200`.
pub(crate) fn assert_field(
    body: &Map<String, Value>,
    field: &str,
    what: &str,
) -> Result<(), OAuth2Error> {
    if let Some(reported) = reported_error_in(body) {
        return Err(build_error(&reported, None));
    }
    match body.get(field) {
        Some(Value::String(value)) if !value.is_empty() => Ok(()),
        _ => Err(client_error(
            ErrorCode::Server,
            format!("the {what} returned a success response with no \"{field}\""),
        )),
    }
}

/// An error the authorization server reported: in a response body, or in
/// the parameters of an authorization response.
#[derive(Debug)]
pub(crate) struct ReportedError {
    pub(crate) error: String,
    pub(crate) description: Option<String>,
    pub(crate) uri: Option<String>,
}

impl ReportedError {
    pub(crate) fn new(error: &str, description: Option<&str>, uri: Option<&str>) -> Self {
        Self {
            error: sanitize_provider_text(error),
            description: description.map(sanitize_provider_text),
            uri: uri.map(sanitize_provider_text),
        }
    }
}

fn reported_error(value: &Value) -> Option<ReportedError> {
    reported_error_in(value.as_object()?)
}

fn reported_error_in(object: &Map<String, Value>) -> Option<ReportedError> {
    let error = object
        .get("error")?
        .as_str()
        .filter(|error| !error.is_empty())?;
    Some(ReportedError::new(
        error,
        object.get("error_description").and_then(Value::as_str),
        object.get("error_uri").and_then(Value::as_str),
    ))
}

/// The typed error for a reported code. A code `spec/errors.yaml` does not
/// list becomes `server_error`, its description naming the code.
pub(crate) fn build_error(reported: &ReportedError, status: Option<StatusCode>) -> OAuth2Error {
    let (code, description) = match reported.error.parse::<ErrorCode>() {
        Ok(code) => (
            code,
            reported
                .description
                .clone()
                .unwrap_or_else(|| reported.error.clone()),
        ),
        Err(_) => (
            ErrorCode::Server,
            match &reported.description {
                Some(description) => format!("{}: {description}", reported.error),
                None => reported.error.clone(),
            },
        ),
    };
    let mut error = client_error(code, description);
    if let Some(status) = status.filter(|status| status.as_u16() >= 400) {
        error = error.with_status(status);
    }
    if let Some(uri) = &reported.uri {
        error = error.with_uri(uri.clone());
    }
    error
}

fn scan_error_code(text: &str) -> Option<ReportedError> {
    let mut rest = text;
    while let Some(start) = rest.find("\"error\"") {
        rest = rest.get(start + "\"error\"".len()..)?;
        let after_colon = rest.trim_start().strip_prefix(':').map(str::trim_start);
        let code = after_colon
            .and_then(|value| value.strip_prefix('"'))
            .and_then(|value| {
                let end = value.find(|character: char| {
                    !(character.is_ascii_lowercase() || character == '_')
                })?;
                let (code, tail) = value.split_at(end);
                (tail.starts_with('"') && (1..=64).contains(&code.len())).then_some(code)
            });
        if let Some(code) = code {
            return Some(ReportedError::new(code, None, None));
        }
    }
    None
}

/// Bounds and flattens text a remote server chose before it reaches an error
/// message: each run of C0 or C1 control characters becomes one space, the
/// result is trimmed, and it is cut at 200 characters.
pub(crate) fn sanitize_provider_text(value: &str) -> String {
    let mut flattened = String::with_capacity(value.len());
    let mut in_control = false;
    for character in value.chars() {
        if character.is_control() {
            if !in_control {
                flattened.push(' ');
            }
            in_control = true;
        } else {
            flattened.push(character);
            in_control = false;
        }
    }
    flattened
        .trim()
        .chars()
        .take(PROVIDER_TEXT_MAX_CHARS)
        .collect()
}

fn describe_media_type(response: &Response<Bytes>) -> String {
    let media_type = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(sanitize_provider_text)
        .unwrap_or_default();
    if media_type.is_empty() {
        "a response".to_owned()
    } else {
        format!("a \"{media_type}\" response")
    }
}

fn describe_json_value(value: &Value) -> &'static str {
    match value {
        Value::Null => "JSON null",
        Value::Array(_) => "a JSON array",
        Value::Bool(_) => "a JSON boolean",
        Value::Number(_) => "a JSON number",
        Value::String(_) => "a JSON string",
        Value::Object(_) => "a JSON object",
    }
}

#[cfg(test)]
mod tests;

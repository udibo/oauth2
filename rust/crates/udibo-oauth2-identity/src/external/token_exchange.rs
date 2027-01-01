//! The `authorization_code` exchange the plain OAuth 2.0 connectors post
//! through ([`GithubProvider`](super::GithubProvider),
//! [`OAuth2Provider`](super::OAuth2Provider) and
//! [`AppleProvider`](super::AppleProvider)). [`OidcProvider`](super::OidcProvider)
//! exchanges through `DirectClient` instead.

use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Response};
use serde_json::{Map, Value};
use udibo_oauth2::transport::{HttpClient, HttpError};

use super::shared::{
    MAX_PROVIDER_RESPONSE_BYTES, SentCredentials, describe, error_body_suffix_without, limits,
    sanitize_provider_text,
};
use super::{ExternalAuthError, ExternalAuthErrorCode};

pub(crate) struct TokenExchange<'a> {
    pub(crate) provider: &'a str,
    pub(crate) display_name: &'a str,
    pub(crate) endpoint: &'a str,
    /// The `Authorization` header, for a client that authenticates there
    /// rather than in `form`.
    pub(crate) authorization: Option<&'a str>,
    /// The form to post, with any client authentication it carries.
    pub(crate) form: Vec<(&'a str, &'a str)>,
    /// The field the connector cannot go on without.
    pub(crate) required_field: &'a str,
    pub(crate) http_error_hint: &'a str,
    pub(crate) token_error_hint: fn(Option<&str>) -> String,
}

/// The value of the required field, non-empty, and the whole token response.
pub(crate) struct TokenExchangeResult {
    pub(crate) value: String,
    pub(crate) raw: Map<String, Value>,
}

struct Reported {
    code: String,
    description: String,
    uri: String,
}

const CREDENTIAL_PARAMS: [&str; 3] = ["client_secret", "code", "code_verifier"];

fn sent_credentials(input: &TokenExchange<'_>) -> SentCredentials {
    let mut sent = SentCredentials::default();
    for (name, value) in &input.form {
        if CREDENTIAL_PARAMS.contains(name) {
            sent.add(value);
        }
    }
    if let Some(authorization) = input.authorization {
        sent.add_basic(authorization);
    }
    sent
}

fn reported_error(value: Option<&Value>, sent: &SentCredentials) -> Option<Reported> {
    let object = value?.as_object()?;
    let text = |name: &str| {
        sanitize_provider_text(
            &sent.redact(object.get(name).and_then(Value::as_str).unwrap_or_default()),
        )
    };
    let code = text("error");
    if code.is_empty() {
        return None;
    }
    let description = text("error_description");
    let uri = text("error_uri");
    Some(Reported {
        code,
        description: if description.is_empty() {
            String::new()
        } else {
            format!(" ({description})")
        },
        uri: if uri.is_empty() {
            String::new()
        } else {
            format!(" [{uri}]")
        },
    })
}

fn describe_json_value(value: &Value) -> String {
    match value {
        Value::Null => "JSON null".to_owned(),
        Value::Array(_) => "a JSON array".to_owned(),
        Value::Bool(_) => "a JSON boolean".to_owned(),
        Value::Number(_) => "a JSON number".to_owned(),
        Value::String(_) => "a JSON string".to_owned(),
        Value::Object(_) => "a JSON object".to_owned(),
    }
}

fn describe_media_type(response: &Response<Bytes>) -> String {
    let media_type = response
        .headers()
        .get(CONTENT_TYPE)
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

/// Posts the code and answers a token response known to be a JSON object
/// carrying the required field. Every failure is `provider_error`; a
/// redirect is refused, never followed, so the client credentials never
/// reach another host.
pub(crate) async fn run_token_exchange(
    http: &dyn HttpClient,
    input: TokenExchange<'_>,
) -> Result<TokenExchangeResult, ExternalAuthError> {
    let fail = |message: String| {
        ExternalAuthError::new(
            input.provider,
            ExternalAuthErrorCode::ProviderError,
            message,
        )
    };
    let display_name = input.display_name;
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(&input.form)
        .finish();
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(input.endpoint)
        .header(ACCEPT, "application/json")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(authorization) = input.authorization {
        request = request.header(AUTHORIZATION, authorization);
    }
    let request = request.body(Bytes::from(body)).map_err(|error| {
        fail(format!(
            "the {display_name} token endpoint \"{}\" is not a valid URL ({}).",
            input.endpoint,
            describe(&error)
        ))
    })?;
    let response = match http.send(request, limits()).await {
        Ok(response) => response,
        Err(error @ HttpError::ResponseTooLarge { .. }) => {
            return Err(fail(format!(
                "the {display_name} token endpoint response exceeded \
                 {MAX_PROVIDER_RESPONSE_BYTES} bytes — refusing to parse a token response this \
                 large."
            ))
            .with_source(error));
        }
        Err(error) => {
            return Err(fail(format!(
                "could not reach the {display_name} token endpoint ({}). Try again.",
                describe(&error)
            ))
            .with_source(error));
        }
    };
    let status = response.status();
    if status.is_redirection() {
        return Err(fail(format!(
            "token endpoint answered with a redirect (HTTP {}), which this exchange refuses to \
             follow — replaying the client credentials to another host would leak them. Point \
             the connector at the {display_name} token endpoint directly.",
            status.as_u16()
        )));
    }
    let sent = sent_credentials(&input);
    let parsed: Option<Value> = serde_json::from_slice(response.body()).ok();
    if !status.is_success() {
        if let Some(reported) = reported_error(parsed.as_ref(), &sent) {
            return Err(fail(format!(
                "token endpoint responded with HTTP {}: \"{}\"{}{}. {} {}",
                status.as_u16(),
                reported.code,
                reported.description,
                reported.uri,
                (input.token_error_hint)(Some(&reported.code)),
                input.http_error_hint
            )));
        }
        return Err(fail(format!(
            "token endpoint responded with HTTP {}{}. {}",
            status.as_u16(),
            error_body_suffix_without(response.body(), &sent),
            input.http_error_hint
        )));
    }
    let parsed = match serde_json::from_slice::<Value>(response.body()) {
        Ok(parsed) => parsed,
        Err(error) => {
            return Err(fail(format!(
                "the {display_name} token endpoint returned {} that was not valid JSON ({}).",
                describe_media_type(&response),
                describe(&error)
            ))
            .with_source(error));
        }
    };
    let Value::Object(object) = parsed else {
        return Err(fail(format!(
            "the {display_name} token endpoint returned {} where a JSON object was required.",
            describe_json_value(&parsed)
        )));
    };
    let reported = reported_error(Some(&Value::Object(object.clone())), &sent);
    let value = object
        .get(input.required_field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    match (reported, value) {
        (None, Some(value)) => Ok(TokenExchangeResult { value, raw: object }),
        (reported, _) => {
            let code = reported.as_ref().map_or_else(
                || format!("missing {}", input.required_field),
                |r| r.code.clone(),
            );
            Err(fail(format!(
                "token exchange failed: \"{code}\"{}{}. {}",
                reported
                    .as_ref()
                    .map(|r| r.description.as_str())
                    .unwrap_or_default(),
                reported
                    .as_ref()
                    .map(|r| r.uri.as_str())
                    .unwrap_or_default(),
                (input.token_error_hint)(reported.as_ref().map(|r| r.code.as_str()))
            )))
        }
    }
}

#[cfg(test)]
mod tests;

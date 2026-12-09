//! Helpers the connectors share: bounded provider text, ID token claim
//! checks, the RFC 9207 issuer check and bounded HTTP reads.

use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response};
use serde_json::{Map, Value};
use udibo_oauth2::clock::is_jwt_expired;
use udibo_oauth2::crypto::timing_safe_equal_string;
use udibo_oauth2::error::OAuth2Error;
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};

use super::{ExternalAuthError, ExternalAuthErrorCode};

/// The longest provider-chosen text an error message quotes, in characters.
pub(crate) const PROVIDER_TEXT_MAX_CHARS: usize = 200;

/// The default clock tolerance for an ID token's `exp`, `nbf` and `iat`
/// (`id_token_clock_tolerance` in `spec/defaults.yaml`).
pub const DEFAULT_ID_TOKEN_CLOCK_TOLERANCE: Duration = Duration::from_secs(120);

/// The deadline on each request a connector sends to a provider.
pub const PROVIDER_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The most response bytes a connector reads from a provider endpoint.
pub const MAX_PROVIDER_RESPONSE_BYTES: usize = 64 * 1024;

pub(crate) fn limits() -> HttpLimits {
    HttpLimits::new(PROVIDER_REQUEST_TIMEOUT, MAX_PROVIDER_RESPONSE_BYTES)
}

/// Each run of control characters becomes one space, the result is
/// trimmed, and it is cut at [`PROVIDER_TEXT_MAX_CHARS`].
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

/// An OAuth 2.0 error as `code: description`, bounded.
pub(crate) fn describe_oauth2_error(error: &OAuth2Error) -> String {
    let code = sanitize_provider_text(error.code().as_str());
    let description = sanitize_provider_text(error.description().unwrap_or_default());
    if description.is_empty() || description == code {
        code
    } else {
        format!("{code}: {description}")
    }
}

/// Any other failure's message, bounded.
pub(crate) fn describe(error: &dyn std::fmt::Display) -> String {
    sanitize_provider_text(&error.to_string())
}

/// A provider-chosen value for an error message: a string as it is,
/// anything else as JSON, `undefined` when absent; bounded.
pub(crate) fn quote_provider_value(value: Option<&Value>) -> String {
    sanitize_provider_text(&match value {
        Some(Value::String(text)) => text.clone(),
        Some(other) => other.to_string(),
        None => "undefined".to_owned(),
    })
}

/// Drops one trailing `/`.
pub(crate) fn strip_trailing_slash(value: &str) -> &str {
    value.strip_suffix('/').unwrap_or(value)
}

/// Refuses a callback whose `iss` (RFC 9207 section 2.4) is not exactly
/// `issuer`, or is absent while `required`. Call it before redeeming the
/// code.
pub(crate) fn assert_authorization_response_issuer(
    provider: &str,
    iss: Option<&str>,
    issuer: &str,
    required: bool,
) -> Result<(), ExternalAuthError> {
    let problem = match iss {
        None if required => {
            "the authorization response is missing `iss`, which the issuer advertises with \
             `authorization_response_iss_parameter_supported` (RFC 9207 section 2.4)"
        }
        None => return Ok(()),
        Some(iss) if iss == issuer => return Ok(()),
        Some(_) => {
            "the authorization response `iss` does not match the issuer the request was sent to \
             (RFC 9207 section 2.4)"
        }
    };
    Err(ExternalAuthError::new(
        provider,
        ExternalAuthErrorCode::InvalidCallback,
        format!(
            "{problem}. The callback did not come from \"{issuer}\" — a response from another \
             provider replayed here, or a provider that does not send the issuer it advertises. \
             Ask the user to start again."
        ),
    ))
}

/// The problem a callback with more than one `iss` has.
pub(crate) const DUPLICATE_ISS_PROBLEM: &str =
    "the authorization response carries more than one `iss` (RFC 9207)";

/// How [`OidcProvider`](super::OidcProvider) treats an ID token's `azp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AzpPolicy {
    /// OpenID Connect Core 3.1.3.7: with several audiences or an `azp`
    /// claim, `azp` must be this client id.
    #[default]
    Conditional,
    /// Skip the check, for a provider that reports another authorized party
    /// than the client redeeming the code (Google's cross-client identity).
    /// `aud` is then the only check binding the token to this client.
    Ignore,
}

/// The inputs of [`assert_id_token_claims`].
pub(crate) struct IdTokenClaims<'a> {
    pub(crate) provider: &'a str,
    pub(crate) claims: &'a Map<String, Value>,
    pub(crate) issuer: &'a str,
    pub(crate) client_id: &'a str,
    pub(crate) expected_nonce: Option<&'a str>,
    pub(crate) azp: AzpPolicy,
    pub(crate) leeway: Duration,
    pub(crate) now: SystemTime,
}

/// OpenID Connect Core 3.1.3.7 claim checks, in order: `iss`, `aud`, `azp`,
/// `exp` (required), `iat` (required) and `nbf` (when present), neither further
/// ahead than the leeway, and `nonce` (when one was sent). The caller has already
/// verified the token's signature.
pub(crate) fn assert_id_token_claims(input: &IdTokenClaims<'_>) -> Result<(), ExternalAuthError> {
    let fail = |message: String| {
        ExternalAuthError::new(
            input.provider,
            ExternalAuthErrorCode::ProviderError,
            message,
        )
    };
    let claims = input.claims;
    if claims.get("iss").and_then(Value::as_str) != Some(input.issuer) {
        return Err(fail(format!(
            "id_token \"iss\" is \"{}\" but the expected issuer is \"{}\" — the token was issued \
             by a different provider, or the configured issuer points at a proxy or the wrong \
             tenant.",
            quote_provider_value(claims.get("iss")),
            input.issuer
        )));
    }
    let aud = claims.get("aud");
    let audience_ok = match aud {
        Some(Value::String(aud)) => aud == input.client_id,
        Some(Value::Array(auds)) => auds.iter().any(|aud| aud.as_str() == Some(input.client_id)),
        _ => false,
    };
    if !audience_ok {
        return Err(fail(format!(
            "id_token \"aud\" ({}) does not include clientId \"{}\" — the token was issued to a \
             different client registration.",
            quote_provider_value(aud),
            input.client_id
        )));
    }
    let audience_count = match aud {
        Some(Value::Array(auds)) => auds.len(),
        _ => 1,
    };
    let azp = claims.get("azp");
    if input.azp == AzpPolicy::Conditional
        && (audience_count > 1 || azp.is_some())
        && azp.and_then(Value::as_str) != Some(input.client_id)
    {
        return Err(fail(format!(
            "id_token \"azp\" ({}) is not this clientId \"{}\" — the token's authorized party is \
             a different client (OpenID Connect Core §3.1.3.7).",
            quote_provider_value(azp),
            input.client_id
        )));
    }
    let exp = claims.get("exp");
    if is_jwt_expired(input.now, exp, input.leeway, true) {
        return Err(fail(format!(
            "id_token is expired or has no \"exp\" claim (exp={}) — reject per OpenID Connect \
             Core §3.1.3.7. Ask the user to start again.",
            quote_provider_value(exp)
        )));
    }
    let latest = input
        .now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_add(input.leeway.as_secs());
    for name in ["iat", "nbf"] {
        let Some(value) = claims.get(name) else {
            if name == "iat" {
                return Err(fail(
                    "id_token has no \"iat\" claim, which OpenID Connect Core §2 requires."
                        .to_owned(),
                ));
            }
            continue;
        };
        #[allow(
            clippy::cast_precision_loss,
            reason = "seconds since 1970 fit an f64 exactly"
        )]
        let ahead = value.as_f64().is_none_or(|time| time > latest as f64);
        if ahead {
            return Err(fail(format!(
                "id_token \"{name}\" ({}) is not a time at or before now plus {}s of clock \
                 tolerance — the provider's clock is wrong, or the token is not valid yet.",
                quote_provider_value(Some(value)),
                input.leeway.as_secs()
            )));
        }
    }
    if let Some(expected) = input.expected_nonce {
        let matches = claims
            .get("nonce")
            .and_then(Value::as_str)
            .is_some_and(|nonce| timing_safe_equal_string(nonce, expected));
        if !matches {
            return Err(ExternalAuthError::new(
                input.provider,
                ExternalAuthErrorCode::NonceMismatch,
                "id_token \"nonce\" does not match this sign-in attempt — possible token replay \
                 or a mixed-up callback. Ask the user to start again.",
            ));
        }
    }
    Ok(())
}

/// Sends a GET with `headers` within the connector limits.
pub(crate) async fn get(
    http: &dyn HttpClient,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<Response<Bytes>, HttpError> {
    get_limited(http, url, headers, limits()).await
}

/// [`get`] with its own limits, for a JWKS read.
pub(crate) async fn get_limited(
    http: &dyn HttpClient,
    url: &str,
    headers: &[(&str, &str)],
    limits: HttpLimits,
) -> Result<Response<Bytes>, HttpError> {
    let mut builder = Request::builder().method(Method::GET).uri(url);
    for (name, value) in headers {
        builder = builder.header(
            *name,
            HeaderValue::from_str(value).map_err(HttpError::transport)?,
        );
    }
    let request = builder.body(Bytes::new()).map_err(HttpError::transport)?;
    http.send(request, limits).await
}

/// `: <body>` for an error message, bounded, or empty for a blank body.
pub(crate) fn error_body_suffix(body: &[u8]) -> String {
    let snippet = sanitize_provider_text(&String::from_utf8_lossy(body));
    if snippet.is_empty() {
        String::new()
    } else {
        format!(": {snippet}")
    }
}

/// An [`HttpError`] reading `source`, as `provider_error`.
pub(crate) fn read_failed(provider: &str, source: &str, error: HttpError) -> ExternalAuthError {
    let message = match &error {
        HttpError::ResponseTooLarge { limit } => format!(
            "{source} response exceeded {limit} bytes — refusing to parse a response this large."
        ),
        other => format!("could not reach {source} ({}). Try again.", describe(other)),
    };
    ExternalAuthError::new(provider, ExternalAuthErrorCode::ProviderError, message)
        .with_source(error)
}

/// `url` with each of `params` set as `URLSearchParams.set` does: the first
/// existing value replaced in place and any others removed, or the pair
/// appended.
pub(crate) fn with_query_params(
    url: &str,
    params: &[(&str, &str)],
) -> Result<String, url::ParseError> {
    let mut url = url::Url::parse(url)?;
    let mut pairs: Vec<(String, String)> = url.query_pairs().into_owned().collect();
    for (name, value) in params {
        let mut seen = false;
        pairs.retain_mut(|(key, existing)| {
            if key != name {
                return true;
            }
            if seen {
                return false;
            }
            seen = true;
            *existing = (*value).to_owned();
            true
        });
        if !seen {
            pairs.push(((*name).to_owned(), (*value).to_owned()));
        }
    }
    if pairs.is_empty() {
        url.set_query(None);
    } else {
        url.query_pairs_mut().clear().extend_pairs(&pairs);
    }
    Ok(url.to_string())
}

#[cfg(test)]
mod tests;

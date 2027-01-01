//! Helpers the connectors share: bounded provider text, ID token claim
//! checks, the RFC 9207 issuer check and bounded HTTP reads.

use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response};
use serde_json::{Map, Value};
use udibo_oauth2::basic_auth::try_parse_basic_auth;
use udibo_oauth2::client::{IdTokenClaimRules, IdTokenRejectedKind, check_id_token_claims};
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

/// Shorter values are left alone: replacing them would garble the message.
const MIN_REDACTED_CHARS: usize = 8;

/// The credentials one request carried, to keep out of the error messages
/// that quote the provider's answer.
#[derive(Default)]
pub(crate) struct SentCredentials(Vec<String>);

impl SentCredentials {
    pub(crate) fn add(&mut self, credential: &str) {
        if credential.chars().count() < MIN_REDACTED_CHARS {
            return;
        }
        let form: String = url::form_urlencoded::byte_serialize(credential.as_bytes()).collect();
        let percent = [
            ("+", "%20"),
            ("%7E", "~"),
            ("%21", "!"),
            ("%27", "'"),
            ("%28", "("),
            ("%29", ")"),
        ]
        .iter()
        .fold(form.clone(), |text, (from, to)| text.replace(from, to));
        self.0.extend([
            credential.to_owned(),
            lower_case_escapes(&form),
            lower_case_escapes(&percent),
            form,
            percent,
            credential.replace('/', "\\/"),
        ]);
    }

    /// Adds the payload of a `Basic` header and the secret inside it.
    pub(crate) fn add_basic(&mut self, authorization: &str) {
        self.add(
            authorization
                .strip_prefix("Basic ")
                .unwrap_or(authorization),
        );
        if let Some(basic) = try_parse_basic_auth(Some(authorization)) {
            self.add(&basic.pass);
        }
    }

    /// `text` with each credential replaced, plain or encoded, and one the
    /// length cap cut short at the end of it.
    pub(crate) fn redact(&self, text: &str) -> String {
        let mut text = self.0.iter().fold(text.to_owned(), |text, credential| {
            text.replace(credential.as_str(), REDACTED)
        });
        let cut = self.0.iter().filter_map(|credential| {
            credential
                .char_indices()
                .skip(MIN_REDACTED_CHARS)
                .map(|(end, _)| end)
                .take_while(|&end| end <= text.len())
                .filter(|&end| text.ends_with(&credential[..end]))
                .max()
        });
        if let Some(cut) = cut.max() {
            text.truncate(text.len() - cut);
            text.push_str(REDACTED);
        }
        text
    }

    /// Whether `error` quotes a credential, which makes it unfit to attach
    /// as a source.
    pub(crate) fn quoted_in(&self, error: &OAuth2Error) -> bool {
        let code = error.code();
        [Some(code.as_str()), error.description(), error.uri()]
            .into_iter()
            .flatten()
            .any(|text| self.redact(text) != text)
    }
}

const REDACTED: &str = "[REDACTED]";

/// `%2F` as `%2f`, which some providers write.
fn lower_case_escapes(encoded: &str) -> String {
    let mut escape = 0;
    encoded
        .chars()
        .map(|character| {
            if character == '%' {
                escape = 2;
                return character;
            }
            if escape == 0 {
                return character;
            }
            escape -= 1;
            character.to_ascii_lowercase()
        })
        .collect()
}

/// An OAuth 2.0 error as `code: description`, bounded.
pub(crate) fn describe_oauth2_error(error: &OAuth2Error) -> String {
    describe_oauth2_error_without(error, &SentCredentials::default())
}

/// [`describe_oauth2_error`] with the credentials the request carried
/// replaced.
pub(crate) fn describe_oauth2_error_without(error: &OAuth2Error, sent: &SentCredentials) -> String {
    let code = sanitize_provider_text(&sent.redact(error.code().as_str()));
    let description = sanitize_provider_text(&sent.redact(error.description().unwrap_or_default()));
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

pub use udibo_oauth2::client::AzpPolicy;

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
    let issuers = [input.issuer.to_owned()];
    let mut rules = IdTokenClaimRules::new(&issuers, input.client_id, input.now)
        .with_azp(input.azp)
        .with_leeway(input.leeway);
    if let Some(nonce) = input.expected_nonce {
        rules = rules.with_nonce(nonce);
    }
    check_id_token_claims(input.claims, &rules).map_err(|rejected| {
        let code = match rejected.kind() {
            IdTokenRejectedKind::NonceMismatch => ExternalAuthErrorCode::NonceMismatch,
            _ => ExternalAuthErrorCode::ProviderError,
        };
        ExternalAuthError::new(input.provider, code, rejected.message().to_owned())
    })
}

/// Sends a GET with `headers` within the connector limits.
pub(crate) async fn get(
    http: &dyn HttpClient,
    url: &str,
    headers: &[(&str, &str)],
) -> Result<Response<Bytes>, HttpError> {
    let mut builder = Request::builder().method(Method::GET).uri(url);
    for (name, value) in headers {
        builder = builder.header(
            *name,
            HeaderValue::from_str(value).map_err(HttpError::transport)?,
        );
    }
    let request = builder.body(Bytes::new()).map_err(HttpError::transport)?;
    http.send(request, limits()).await
}

/// `: <body>` for an error message, bounded, or empty for a blank body.
pub(crate) fn error_body_suffix(body: &[u8]) -> String {
    error_body_suffix_without(body, &SentCredentials::default())
}

/// [`error_body_suffix`] with the credentials the request carried replaced.
pub(crate) fn error_body_suffix_without(body: &[u8], sent: &SentCredentials) -> String {
    let snippet = sanitize_provider_text(&sent.redact(&String::from_utf8_lossy(body)));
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

/// Whether `value` may be a provider endpoint or issuer: an absolute `https`
/// URL, or plain `http` only when the host is written exactly `localhost`,
/// `127.0.0.1` or `[::1]` (any letter case, any port), for development. A URL
/// with user information, a fragment or a backslash is refused, so every
/// language reads the same host from it.
pub(crate) fn is_provider_url(value: &str) -> bool {
    if value.contains(['#', '\\']) {
        return false;
    }
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(host) = url.host_str().filter(|host| !host.is_empty()) else {
        return false;
    };
    match url.scheme() {
        "https" => true,
        "http" => matches!(host, "localhost" | "127.0.0.1" | "[::1]") && written_loopback(value),
        _ => false,
    }
}

/// Whether `value` may be the callback URI of an external sign-in: any URL
/// [`is_provider_url`] accepts, or plain `http` on a subdomain of `localhost`
/// written as dot-separated letters, digits and hyphens (such as
/// `http://tenant.localhost:8000/callback`), for development, since browsers
/// resolve every `*.localhost` name to loopback.
pub(crate) fn is_callback_url(value: &str) -> bool {
    if is_provider_url(value) {
        return true;
    }
    if value.contains(['#', '\\']) {
        return false;
    }
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    let Some(authority) = strip_prefix_ignore_case(value, "http://") else {
        return false;
    };
    let end = authority.find([':', '/', '?']).unwrap_or(authority.len());
    let written = authority[..end].to_ascii_lowercase();
    url.host_str() == Some(written.as_str()) && is_localhost_subdomain(&written)
}

fn is_localhost_subdomain(host: &str) -> bool {
    let Some(labels) = host.strip_suffix(".localhost") else {
        return false;
    };
    labels.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn written_loopback(value: &str) -> bool {
    let Some(authority) = strip_prefix_ignore_case(value, "http://") else {
        return false;
    };
    ["localhost", "127.0.0.1", "[::1]"].iter().any(|host| {
        strip_prefix_ignore_case(authority, host).is_some_and(|rest| {
            rest.chars()
                .next()
                .is_none_or(|next| matches!(next, ':' | '/' | '?'))
        })
    })
}

fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let head = value.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| value.get(prefix.len()..))
        .flatten()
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

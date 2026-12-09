//! The claim checks an ID token from the token endpoint must pass.

use std::time::{Duration, SystemTime};

use serde_json::{Map, Value};

use super::http::client_error;
use crate::clock::is_jwt_expired;
use crate::crypto::base64url_decode;
use crate::error::{ErrorCode, OAuth2Error};

/// The clock tolerance on an ID token's `exp` (`id_token_clock_tolerance`
/// in `spec/defaults.yaml`).
pub(crate) const ID_TOKEN_CLOCK_TOLERANCE: Duration = Duration::from_secs(120);

/// What an ID token from the token endpoint is held to.
pub(crate) struct IdTokenExpectations<'a> {
    /// Issuers `iss` may equal; empty when the client knows no issuer.
    pub(crate) issuers: &'a [String],
    pub(crate) client_id: &'a str,
    pub(crate) now: SystemTime,
}

/// Refuses an ID token whose payload does not decode, or whose `iss`, `aud`
/// or `exp` (with [`ID_TOKEN_CLOCK_TOLERANCE`]) fails OpenID Connect Core
/// 1.0 §3.1.3.7 steps 2, 3 and 9. The
/// signature is not checked: the token came straight from the token
/// endpoint (step 6).
pub(crate) fn check_id_token_claims(
    id_token: &Value,
    expected: &IdTokenExpectations<'_>,
) -> Result<(), OAuth2Error> {
    match id_token_problem(id_token, expected) {
        None => Ok(()),
        Some(problem) => Err(client_error(
            ErrorCode::Server,
            format!(
                "the token endpoint returned an id_token {problem} \
                 (OpenID Connect Core 1.0 §3.1.3.7)"
            ),
        )),
    }
}

fn id_token_problem(id_token: &Value, expected: &IdTokenExpectations<'_>) -> Option<&'static str> {
    let Some(claims) = id_token.as_str().and_then(decode_payload) else {
        return Some("that is not a JWT with a JSON object payload");
    };
    if !expected.issuers.is_empty() {
        let iss = claims.get("iss").and_then(Value::as_str);
        if !iss.is_some_and(|iss| expected.issuers.iter().any(|issuer| issuer == iss)) {
            return Some("whose iss is not the issuer");
        }
    }
    let names_client = |value: &Value| value.as_str() == Some(expected.client_id);
    let audience_ok = match claims.get("aud") {
        Some(Value::Array(audiences)) => audiences.iter().any(names_client),
        Some(aud) => names_client(aud),
        None => false,
    };
    if !audience_ok {
        return Some("whose aud does not include this client");
    }
    if is_jwt_expired(
        expected.now,
        claims.get("exp"),
        ID_TOKEN_CLOCK_TOLERANCE,
        true,
    ) {
        return Some("that has expired");
    }
    None
}

fn decode_payload(id_token: &str) -> Option<Map<String, Value>> {
    let mut parts = id_token.split('.');
    let (Some(_), Some(payload), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let bytes = base64url_decode(payload).ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        Value::Object(claims) => Some(claims),
        _ => None,
    }
}

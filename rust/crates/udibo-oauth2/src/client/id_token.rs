//! The claim rules an ID token must pass once its signature verifies.

use std::time::{Duration, SystemTime};

use serde_json::{Map, Value};

use super::id_token_keys::{IdTokenRejected, IdTokenRejectedKind, quote};
use crate::clock::is_jwt_expired;
use crate::crypto::timing_safe_equal_string;

/// The clock tolerance on an ID token's `exp`, `iat` and `nbf`
/// (`id_token_clock_tolerance` in `spec/defaults.yaml`).
pub const ID_TOKEN_CLOCK_TOLERANCE: Duration = Duration::from_secs(120);

/// How an ID token's `azp` is checked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum AzpPolicy {
    /// OpenID Connect Core 1.0 §3.1.3.7: with several audiences or an `azp`
    /// claim, `azp` must be this client id.
    #[default]
    Conditional,
    /// Skip the check, for a provider that reports another authorized party
    /// than the client redeeming the code (Google's cross-client identity).
    /// `aud` is then the only check binding the token to this client.
    Ignore,
}

/// What [`check_id_token_claims`] holds an ID token's claims to.
///
/// # Example
///
/// ```
/// use std::time::{Duration, SystemTime};
///
/// use udibo_oauth2::client::{IdTokenClaimRules, check_id_token_claims};
///
/// let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
/// let claims = serde_json::json!({
///     "iss": "https://auth.example.com",
///     "sub": "user-1",
///     "aud": "my-app",
///     "exp": 1_700_000_300,
///     "iat": 1_700_000_000,
/// });
/// let issuers = ["https://auth.example.com".to_owned()];
/// let rules = IdTokenClaimRules::new(&issuers, "my-app", now);
/// assert!(check_id_token_claims(claims.as_object().unwrap(), &rules).is_ok());
/// ```
#[derive(Clone, Copy, Debug)]
#[must_use]
pub struct IdTokenClaimRules<'a> {
    issuers: &'a [String],
    client_id: &'a str,
    now: SystemTime,
    expected_nonce: Option<&'a str>,
    azp: AzpPolicy,
    leeway: Duration,
    original: Option<&'a Map<String, Value>>,
}

impl<'a> IdTokenClaimRules<'a> {
    /// `iss` must equal one of `issuers`, and `aud` must include
    /// `client_id`, at time `now`, with [`ID_TOKEN_CLOCK_TOLERANCE`] and
    /// the conditional `azp` rule.
    pub fn new(issuers: &'a [String], client_id: &'a str, now: SystemTime) -> Self {
        Self {
            issuers,
            client_id,
            now,
            expected_nonce: None,
            azp: AzpPolicy::Conditional,
            leeway: ID_TOKEN_CLOCK_TOLERANCE,
            original: None,
        }
    }

    /// The `nonce` sent on the authorization request, which the token must
    /// repeat.
    pub fn with_nonce(mut self, nonce: &'a str) -> Self {
        self.expected_nonce = Some(nonce);
        self
    }

    /// How `azp` is checked.
    pub fn with_azp(mut self, azp: AzpPolicy) -> Self {
        self.azp = azp;
        self
    }

    /// The clock-skew allowance for `exp`, `iat` and `nbf`.
    pub fn with_leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway;
        self
    }

    /// The claims of the ID token this one replaces after a refresh; its
    /// `iss` and `sub` must be repeated (OpenID Connect Core 1.0 §12.2).
    pub fn with_original(mut self, original: &'a Map<String, Value>) -> Self {
        self.original = Some(original);
        self
    }
}

/// Applies OpenID Connect Core 1.0 §3.1.3.7 in order: `iss`, `aud`, `azp`
/// (when `aud` has several values or `azp` is present), `exp` (required),
/// `iat` (required) and `nbf`, neither further ahead than the tolerance,
/// then `nonce` when one was sent, then for a refreshed token the original
/// `iss` and `sub`. `acr` and `auth_time` are not checked. The signature
/// must already have been verified, as
/// [`IdTokenKeySet::verify`](super::IdTokenKeySet::verify) does.
///
/// # Errors
///
/// The first rule the claims break: [`IdTokenRejectedKind::NonceMismatch`]
/// for the `nonce`, [`IdTokenRejectedKind::Invalid`] for any other.
pub fn check_id_token_claims(
    claims: &Map<String, Value>,
    rules: &IdTokenClaimRules<'_>,
) -> Result<(), IdTokenRejected> {
    let iss = claims.get("iss");
    if !iss
        .and_then(Value::as_str)
        .is_some_and(|iss| rules.issuers.iter().any(|issuer| issuer == iss))
    {
        return Err(IdTokenRejected::new(format!(
            "id_token \"iss\" is \"{}\" but the expected issuer is \"{}\" — the token was issued \
             by a different provider, or the configured issuer points at a proxy or the wrong \
             tenant.",
            quote(iss),
            rules
                .issuers
                .first()
                .map(String::as_str)
                .unwrap_or_default()
        )));
    }
    let aud = claims.get("aud");
    let audience_ok = match aud {
        Some(Value::String(aud)) => aud == rules.client_id,
        Some(Value::Array(auds)) => auds.iter().any(|aud| aud.as_str() == Some(rules.client_id)),
        _ => false,
    };
    if !audience_ok {
        return Err(IdTokenRejected::new(format!(
            "id_token \"aud\" ({}) does not include clientId \"{}\" — the token was issued to a \
             different client registration.",
            quote(aud),
            rules.client_id
        )));
    }
    let audience_count = match aud {
        Some(Value::Array(auds)) => auds.len(),
        _ => 1,
    };
    let azp = claims.get("azp");
    if rules.azp == AzpPolicy::Conditional
        && (audience_count > 1 || azp.is_some())
        && azp.and_then(Value::as_str) != Some(rules.client_id)
    {
        return Err(IdTokenRejected::new(format!(
            "id_token \"azp\" ({}) is not this clientId \"{}\" — the token's authorized party is \
             a different client (OpenID Connect Core §3.1.3.7).",
            quote(azp),
            rules.client_id
        )));
    }
    let exp = claims.get("exp");
    if is_jwt_expired(rules.now, exp, rules.leeway, true) {
        return Err(IdTokenRejected::new(format!(
            "id_token is expired or has no \"exp\" claim (exp={}) — reject per OpenID Connect \
             Core §3.1.3.7. Ask the user to start again.",
            quote(exp)
        )));
    }
    let latest = rules
        .now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_add(rules.leeway.as_secs());
    for name in ["iat", "nbf"] {
        let Some(value) = claims.get(name) else {
            if name == "iat" {
                return Err(IdTokenRejected::new(
                    "id_token has no \"iat\" claim, which OpenID Connect Core §2 requires.",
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
            return Err(IdTokenRejected::new(format!(
                "id_token \"{name}\" ({}) is not a time at or before now plus {}s of clock \
                 tolerance — the provider's clock is wrong, or the token is not valid yet.",
                quote(Some(value)),
                rules.leeway.as_secs()
            )));
        }
    }
    if let Some(expected) = rules.expected_nonce {
        let matches = claims
            .get("nonce")
            .and_then(Value::as_str)
            .is_some_and(|nonce| timing_safe_equal_string(nonce, expected));
        if !matches {
            return Err(IdTokenRejected::with_kind(
                IdTokenRejectedKind::NonceMismatch,
                "id_token \"nonce\" does not match this sign-in attempt — possible token replay \
                 or a mixed-up callback. Ask the user to start again.",
            ));
        }
    }
    if let Some(original) = rules.original
        && (claims.get("iss") != original.get("iss") || claims.get("sub") != original.get("sub"))
    {
        return Err(IdTokenRejected::new(
            "a refreshed id_token must keep the original \"iss\" and \"sub\" (OpenID Connect \
             Core §12.2).",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;

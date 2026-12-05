//! The OpenID Connect authentication controls of an authorization request
//! (`prompt`, `max_age`, `acr_values`) and the check of an authentication
//! against them.

use std::time::{SystemTime, UNIX_EPOCH};

use super::Form;
use crate::error::{ErrorCode, OAuth2Error};
use crate::models::{AuthenticationContext, AuthenticationRequest};

/// The `prompt` values the authorization server enforces on its own.
pub const DEFAULT_PROMPT_VALUES_SUPPORTED: &[&str] = &["none", "login", "consent"];

const MAX_AUTH_TIME_SKEW_SECONDS: i128 = 60;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// What a sign-in hook reports about the authentication behind the user it
/// returns, as [`satisfies_authentication_request`] reads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthenticationOutcome {
    /// The verified authentication event, when known.
    pub authentication_context: Option<AuthenticationContext>,
    /// `true` only when the user actively authenticated in response to this
    /// authorization request, which is what `prompt=login` and `max_age=0`
    /// ask for. A session that merely exists, or was refreshed, is not that.
    pub reauthenticated: bool,
}

impl AuthenticationOutcome {
    /// An outcome with the event `authentication_context`.
    pub fn new(
        authentication_context: Option<AuthenticationContext>,
        reauthenticated: bool,
    ) -> Self {
        Self {
            authentication_context,
            reauthenticated,
        }
    }
}

fn space_delimited(value: Option<&str>) -> Vec<String> {
    let mut values: Vec<String> = Vec::new();
    for value in value
        .unwrap_or("")
        .split(' ')
        .filter(|value| !value.is_empty())
    {
        if !values.iter().any(|seen| seen == value) {
            values.push(value.to_owned());
        }
    }
    values
}

fn invalid_request(description: &'static str) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidRequest, description)
}

/// Validates the `prompt`, `max_age` and `acr_values` of an authorization
/// request. A parameter sent without a value counts as omitted (OpenID
/// Connect Core section 3.1.2.1). The returned request has no `resource`;
/// the authorization endpoint adds the one it read.
///
/// # Errors
///
/// [`ErrorCode::InvalidRequest`] for a repeated parameter, a `prompt` value
/// not in `prompt_values_supported`, `none` combined with another `prompt`
/// value, or a `max_age` that is not a non-negative integer up to 2^53 - 1.
pub fn parse_authentication_request(
    params: &Form,
    prompt_values_supported: &[impl AsRef<str>],
) -> Result<AuthenticationRequest, OAuth2Error> {
    for name in ["prompt", "max_age", "acr_values"] {
        if params.count(name) > 1 {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidRequest,
                format!("{name} parameter must not be repeated"),
            ));
        }
    }
    let prompt = space_delimited(params.get("prompt"));
    if prompt.iter().any(|value| {
        !prompt_values_supported
            .iter()
            .any(|supported| supported.as_ref() == value)
    }) {
        return Err(invalid_request("prompt value not supported"));
    }
    if prompt.len() > 1 && prompt.iter().any(|value| value == "none") {
        return Err(invalid_request(
            "prompt=none cannot be combined with other prompt values",
        ));
    }
    let max_age = match params.get("max_age").filter(|value| !value.is_empty()) {
        None => None,
        Some(raw) => Some(
            raw.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| raw.parse::<u64>().ok())
                .flatten()
                .filter(|value| *value <= MAX_SAFE_INTEGER)
                .ok_or_else(|| invalid_request("max_age must be a non-negative integer"))?,
        ),
    };
    Ok(AuthenticationRequest {
        prompt,
        max_age,
        acr_values: space_delimited(params.get("acr_values")),
        resource: None,
    })
}

fn epoch_seconds(now: SystemTime) -> i128 {
    match now.duration_since(UNIX_EPOCH) {
        Ok(elapsed) => i128::from(elapsed.as_secs()),
        Err(before) => {
            let before = before.duration();
            -i128::from(before.as_secs()) - i128::from(before.subsec_nanos() > 0)
        }
    }
}

/// Why `outcome` does not satisfy `request`, as an `error_description`, or
/// `None` when it does.
pub(crate) fn authentication_shortfall(
    request: &AuthenticationRequest,
    outcome: &AuthenticationOutcome,
    now: SystemTime,
) -> Option<&'static str> {
    if request.prompt.iter().any(|value| value == "login") && !outcome.reauthenticated {
        return Some("prompt=login requires the user to authenticate again");
    }
    if request.max_age == Some(0) && !outcome.reauthenticated {
        return Some("max_age=0 requires the user to authenticate again");
    }
    let max_age = request.max_age?;
    let Some(auth_time) = outcome
        .authentication_context
        .as_ref()
        .and_then(|context| context.auth_time)
    else {
        return Some("max_age requires the time the user authenticated");
    };
    let age = epoch_seconds(now) - i128::from(auth_time);
    if age < -MAX_AUTH_TIME_SKEW_SECONDS {
        return Some("the user's authentication time is in the future");
    }
    if max_age > 0 && age > i128::from(max_age) {
        return Some("the user's last authentication is older than max_age");
    }
    None
}

/// Whether an authentication meets the request's `prompt=login` and
/// `max_age` controls: the check the authorization server applies to what
/// the sign-in hook returns before it issues a code. Call it from the hook
/// with the session's event to decide whether to send the user to sign in
/// again instead of returning them.
///
/// `prompt=login` and `max_age=0`, which OpenID Connect Core makes
/// equivalent, need `reauthenticated`. Any `max_age` needs a recorded
/// `auth_time`, since the ID token must carry one, never more than a minute
/// in the future. Above zero, it must also be no older than `max_age`
/// seconds, whether or not the user re-authenticated. `acr_values` is a
/// preference and never fails the check.
///
/// # Example
///
/// ```
/// use std::time::{Duration, UNIX_EPOCH};
///
/// use udibo_oauth2::authorization::{satisfies_authentication_request, AuthenticationOutcome};
/// use udibo_oauth2::models::{AuthenticationContext, AuthenticationRequest};
///
/// let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
/// let mut request = AuthenticationRequest::default();
/// request.max_age = Some(300);
/// let fresh = AuthenticationOutcome::new(
///     Some(AuthenticationContext { auth_time: Some(1_699_999_900), ..Default::default() }),
///     false,
/// );
/// assert!(satisfies_authentication_request(&request, &fresh, now));
/// ```
pub fn satisfies_authentication_request(
    request: &AuthenticationRequest,
    outcome: &AuthenticationOutcome,
    now: SystemTime,
) -> bool {
    authentication_shortfall(request, outcome, now).is_none()
}

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};

/// The verified claims of one authentication event, supplied by application
/// policy.
///
/// Capture it when an authorization code is issued and persist it on codes and
/// tokens; refresh rotations keep the original event. Leave a claim out when
/// it is unknown: neither a requested assurance level nor a token's issue time
/// is evidence.
///
/// # Example
///
/// ```
/// use udibo_oauth2::models::AuthenticationContext;
///
/// let event = AuthenticationContext {
///     auth_time: Some(1_700_000_000),
///     acr: Some("urn:example:password".to_owned()),
///     amr: Some(vec!["pwd".to_owned()]),
/// };
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthenticationContext {
    /// When the user authenticated, in seconds since the Unix epoch; not the
    /// token's issue time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<u64>,
    /// The authentication context achieved, never the one requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// The authentication methods used; `None` when the complete set is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<String>>,
}

/// The OpenID Connect authentication controls of one authorization request,
/// validated by the authorization server and handed to the application's
/// sign-in and consent callbacks.
///
/// The server enforces what it can verify: `prompt=none` never reaches a login
/// or consent page, and a code is issued only when the returned authentication
/// satisfies `prompt=login` and `max_age`. `acr_values` is a preference the
/// application meets as it can; report the `acr` it actually achieved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthenticationRequest {
    /// The requested `prompt` values; empty when absent.
    pub prompt: Vec<String>,
    /// The requested `max_age` in seconds, when present.
    pub max_age: Option<u64>,
    /// The requested `acr_values` in preference order; empty when absent.
    pub acr_values: Vec<String>,
    /// The syntactically valid `resource` (RFC 8707) the client asked for,
    /// exactly as spelled and not yet accepted by the resource policy, which
    /// runs after consent. Show it on the consent screen; do not record
    /// consent for it as granted until a code is issued.
    pub resource: Option<String>,
}

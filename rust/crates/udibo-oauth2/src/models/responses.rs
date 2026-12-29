use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, UnknownErrorCode};
use crate::secret::SecretString;

/// An OAuth 2.0 error response body (RFC 6749 section 5.2).
///
/// `error` is a string rather than an [`ErrorCode`] so a client can read a
/// server's codes that this crate does not know; [`code`](Self::code) parses it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorResponse {
    /// The error code.
    pub error: String,
    /// A human-readable description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_description: Option<String>,
    /// A page with more about the error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_uri: Option<String>,
}

impl ErrorResponse {
    /// The error code, when it is one `spec/errors.yaml` lists.
    pub fn code(&self) -> Result<ErrorCode, UnknownErrorCode> {
        self.error.parse()
    }
}

/// Authorization server metadata (RFC 8414 section 2), served at
/// `/.well-known/oauth-authorization-server`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AuthorizationServerMetadata {
    /// The authorization server's issuer identifier, a URL.
    pub issuer: String,
    /// The authorization endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    /// The token endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    /// The client authentication methods the token endpoint supports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    /// The token introspection endpoint (RFC 7662).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_endpoint: Option<String>,
    /// The token revocation endpoint (RFC 7009).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    /// The device authorization endpoint (RFC 8628).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_authorization_endpoint: Option<String>,
    /// The OpenID Connect userinfo endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_endpoint: Option<String>,
    /// The OpenID Connect RP-initiated logout endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_session_endpoint: Option<String>,
    /// The PKCE code challenge methods supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_challenge_methods_supported: Option<Vec<String>>,
    /// The scopes supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scopes_supported: Option<Vec<String>>,
    /// The claim names the server can supply values for (OpenID Connect Discovery section 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims_supported: Option<Vec<String>>,
    /// The response types supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_types_supported: Option<Vec<String>>,
    /// Whether every authorization response carries `iss` (RFC 9207 section 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_response_iss_parameter_supported: Option<bool>,
    /// Whether the authorization endpoint accepts a `request` object. This server advertises `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_parameter_supported: Option<bool>,
    /// Whether the authorization endpoint accepts `request_uri`; absent means `true`. This server advertises `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_uri_parameter_supported: Option<bool>,
    /// The grant types supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types_supported: Option<Vec<String>>,
    /// The JWKS document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// The JWS algorithms ID tokens may be signed with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_signing_alg_values_supported: Option<Vec<String>>,
    /// The DPoP proof algorithms accepted (RFC 9449 section 5.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_signing_alg_values_supported: Option<Vec<String>>,
    /// The subject identifier types supported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_types_supported: Option<Vec<String>>,
    /// The `prompt` values the authorization endpoint honors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt_values_supported: Option<Vec<String>>,
    /// The authentication context class references the server can achieve.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr_values_supported: Option<Vec<String>>,
}

impl AuthorizationServerMetadata {
    /// Metadata naming only `issuer`.
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            ..Self::default()
        }
    }
}

/// The device authorization endpoint's response (RFC 8628 section 3.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceAuthorizationResponse {
    /// The device code the client polls with.
    pub device_code: SecretString,
    /// The code the user types on the verification page.
    pub user_code: SecretString,
    /// The verification page.
    pub verification_uri: String,
    /// The verification page with the user code filled in. Expose it only to
    /// show it to the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_uri_complete: Option<SecretString>,
    /// The codes' lifetime in seconds.
    pub expires_in: u64,
    /// The minimum polling interval in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn error_responses_parse_known_and_unknown_codes() {
        let known: ErrorResponse =
            serde_json::from_value(json!({ "error": "invalid_grant" })).unwrap();
        assert_eq!(known.code(), Ok(ErrorCode::InvalidGrant));
        assert_eq!(known.error_description, None);

        let unknown: ErrorResponse =
            serde_json::from_value(json!({ "error": "vendor_error", "error_uri": "https://e.x" }))
                .unwrap();
        assert_eq!(unknown.code(), Err(UnknownErrorCode));
        assert_eq!(
            serde_json::to_value(&unknown).unwrap(),
            json!({ "error": "vendor_error", "error_uri": "https://e.x" })
        );
    }

    #[test]
    fn metadata_writes_only_the_fields_it_has() {
        let mut metadata = AuthorizationServerMetadata::new("https://auth.example");
        metadata.token_endpoint = Some("https://auth.example/token".to_owned());
        metadata.request_uri_parameter_supported = Some(false);
        assert_eq!(
            serde_json::to_value(&metadata).unwrap(),
            json!({
                "issuer": "https://auth.example",
                "token_endpoint": "https://auth.example/token",
                "request_uri_parameter_supported": false,
            })
        );
    }

    #[test]
    fn device_authorization_responses_round_trip() {
        let body = json!({
            "device_code": "GmRhmhcxhwAzkoEqiMEg_DnyEysNkuNhszIySk9eS",
            "user_code": "WDJB-MJHT",
            "verification_uri": "https://example.com/device",
            "verification_uri_complete": "https://example.com/device?user_code=WDJB-MJHT",
            "expires_in": 1800,
            "interval": 5,
        });
        let response: DeviceAuthorizationResponse = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(response.user_code.expose_secret(), "WDJB-MJHT");
        assert_eq!(serde_json::to_value(&response).unwrap(), body);
        let printed = format!("{response:?}");
        assert!(!printed.contains("WDJB-MJHT"), "{printed}");
    }
}

use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::OAuth2Types;
use crate::models::AuthenticationContext;
use crate::scope::Scope;
use crate::secret::SecretString;

/// An access token, as token services store and the resource server reads it.
///
/// A token store must persist and restore every field it is given, except
/// [`nonce`](Self::nonce): dropping [`resource`](Self::resource),
/// [`actor`](Self::actor) or [`confirmation`](Self::confirmation) widens what
/// the token allows.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Token<T: OAuth2Types> {
    /// The access token.
    pub access_token: SecretString,
    /// When the access token expires.
    pub access_token_expires_at: Option<SystemTime>,
    /// The client the token was issued to.
    pub client: T::Client,
    /// The user the token was issued for; `None` for a machine token.
    pub user: Option<T::User>,
    /// The exact resource URI (RFC 8707) the token is bound to. Persist and
    /// restore it on every read, refresh and revoked records included; never
    /// derive it from a later request or the client's current configuration.
    pub resource: Option<String>,
    /// The scope granted to the token.
    pub scope: Option<Scope>,
    /// The verified claims the token carried, when the reader had them: a
    /// validated JWT's payload or an introspection response.
    pub claims: Option<Map<String, Value>>,
    /// The authorization code the token was issued from, for replay detection
    /// (RFC 6819).
    pub code: Option<SecretString>,
    /// The lowercase hex SHA-256 digest of the PKCE `code_verifier` that
    /// redeemed [`code`](Self::code). Persist it with the code.
    pub code_verifier_hash: Option<String>,
    /// The OpenID Connect nonce carried from the authorization code to the ID
    /// token. Token stores do not persist it.
    pub nonce: Option<String>,
    /// The authentication event inherited from the code or refresh ancestor.
    /// Persist and restore it; never rebuild it from the current session.
    pub authentication_context: Option<AuthenticationContext>,
    /// The party acting on the subject's behalf (RFC 8693 section 4.1), on a
    /// token issued by token exchange.
    pub actor: Option<ActorClaim>,
    /// The lowercase hex SHA-256 digest of the access token this one was
    /// exchanged from. Revoking that token revokes this one, recursively.
    pub exchanged_from: Option<String>,
    /// The key the token is bound to (RFC 9449 section 6). A store that drops
    /// it turns a sender-constrained token into a bearer token.
    pub confirmation: Option<TokenConfirmation>,
}

impl<T: OAuth2Types> Token<T> {
    /// A token with `access_token` issued to `client` and every optional field
    /// empty.
    pub fn new(access_token: impl Into<SecretString>, client: T::Client) -> Self {
        Self {
            access_token: access_token.into(),
            access_token_expires_at: None,
            client,
            user: None,
            resource: None,
            scope: None,
            claims: None,
            code: None,
            code_verifier_hash: None,
            nonce: None,
            authentication_context: None,
            actor: None,
            exchanged_from: None,
            confirmation: None,
        }
    }
}

/// An access token with its refresh token.
///
/// [`token.access_token`](Token::access_token) may be empty on a record a
/// token service returns from a refresh-token lookup: the server never reads
/// it there, so a store that keeps only digests need not recover it.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RefreshToken<T: OAuth2Types> {
    /// The access token and everything it carries.
    pub token: Token<T>,
    /// The refresh token.
    pub refresh_token: SecretString,
    /// Original grant, or the accompanying access scope when absent.
    pub refresh_scope: Option<Scope>,
    /// When the refresh token expires.
    pub refresh_token_expires_at: Option<SystemTime>,
    /// The rotation family, assigned at first issuance and inherited by every
    /// rotation, so replay of a rotated-out member can revoke the family.
    pub family_id: Option<String>,
    /// When the rotation family was first issued. It anchors the family's
    /// absolute expiry, so a store must persist and restore it; a record
    /// without one rotates once uncapped and is anchored from then on.
    pub family_created_at: Option<SystemTime>,
    /// When the refresh grant rotated this token out. Needed by the replay
    /// grace period and family revocation.
    pub rotated_at: Option<SystemTime>,
}

impl<T: OAuth2Types> RefreshToken<T> {
    /// A refresh token record for `token` with every optional field empty.
    pub fn new(token: Token<T>, refresh_token: impl Into<SecretString>) -> Self {
        Self {
            token,
            refresh_token: refresh_token.into(),
            refresh_scope: None,
            refresh_token_expires_at: None,
            family_id: None,
            family_created_at: None,
            rotated_at: None,
        }
    }
}

/// The RFC 7800 `cnf` claim of a sender-constrained token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenConfirmation {
    /// The base64url RFC 7638 SHA-256 thumbprint of the DPoP proof key.
    pub jkt: String,
}

/// The RFC 8693 `act` claim: who is acting, and the actor it acted through,
/// most recent actor outermost.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorClaim {
    /// The actor's subject: a user's subject, or a client id for a client.
    pub sub: String,
    /// The client the actor's credential was issued to.
    pub client_id: String,
    /// The actor this one acted through, when the subject token was delegated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActorClaim>>,
}

/// The `token_type` of a token response. It is written as `Bearer` or
/// `DPoP` and read case-insensitively (RFC 6749 section 7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub enum TokenType {
    /// A bearer token (RFC 6750).
    Bearer,
    /// A token bound to a DPoP proof key (RFC 9449 section 5).
    #[serde(rename = "DPoP")]
    DPoP,
}

impl<'de> Deserialize<'de> for TokenType {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        if name.eq_ignore_ascii_case("bearer") {
            Ok(Self::Bearer)
        } else if name.eq_ignore_ascii_case("dpop") {
            Ok(Self::DPoP)
        } else {
            Err(serde::de::Error::custom("unsupported token_type"))
        }
    }
}

/// The token endpoint's successful response (RFC 6749 section 5.1).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenResponse {
    /// `DPoP` for a token bound to a DPoP proof key, otherwise `Bearer`.
    pub token_type: TokenType,
    /// The type of the issued token, on token exchange responses (RFC 8693
    /// section 2.2.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_token_type: Option<String>,
    /// The access token.
    pub access_token: SecretString,
    /// The access token's lifetime in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u64>,
    /// A refresh token for new access tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<SecretString>,
    /// The granted scope, space-delimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The OpenID Connect ID token, when `openid` was granted to a user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

// This type is the explicit wire body. Never debug-print its ID token.
impl std::fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenResponse")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// The `aud` of an introspection response: one audience or several.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    /// A single audience.
    One(String),
    /// Several audiences.
    Many(Vec<String>),
}

/// A token introspection response (RFC 7662 section 2.2).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct IntrospectionResponse {
    /// Whether the token is active.
    pub active: bool,
    /// The actor chain of a token issued by token exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<ActorClaim>,
    /// The key a DPoP-bound token is bound to (RFC 9449 section 6.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<TokenConfirmation>,
    /// The token's scope, space-delimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The client the token was issued to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// A human-readable identifier for the resource owner.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The token's type, such as `Bearer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_type: Option<String>,
    /// Expiry, in seconds since the Unix epoch. A JSON number, which a NumericDate
    /// may write with a fraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<f64>,
    /// Issue time, in seconds since the Unix epoch. A JSON number, which a NumericDate
    /// may write with a fraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<f64>,
    /// Not-before time, in seconds since the Unix epoch. A JSON number, which a NumericDate
    /// may write with a fraction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<f64>,
    /// The resource owner. Absent for a machine token, which `client_id`
    /// identifies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// The audiences the token is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<Audience>,
    /// The token's issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iss: Option<String>,
    /// The token's unique identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Extension members, which RFC 7662 lets a server add. Do not reuse a
    /// typed member's name here: serializing would write it twice.
    #[serde(flatten)]
    pub extensions: Map<String, Value>,
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::models::Client;

    #[derive(Clone, Debug)]
    struct TestClient;

    impl Client for TestClient {
        fn id(&self) -> &str {
            "client"
        }
    }

    #[derive(Clone, Debug)]
    struct Types;

    impl OAuth2Types for Types {
        type Client = TestClient;
        type User = String;
    }

    #[test]
    fn a_new_token_has_only_its_access_token_and_client() {
        let token = Token::<Types>::new("at", TestClient);
        assert_eq!(token.access_token.expose_secret(), "at");
        assert_eq!(token.client.id(), "client");
        assert!(token.user.is_none() && token.scope.is_none() && token.resource.is_none());
        assert!(format!("{token:?}").contains("SecretString([REDACTED])"));
        assert!(!format!("{token:?}").contains("\"at\""));

        let refresh = RefreshToken::new(token, "rt");
        assert_eq!(refresh.refresh_token.expose_secret(), "rt");
        assert!(refresh.family_id.is_none() && refresh.rotated_at.is_none());
    }

    #[test]
    fn token_responses_omit_absent_fields() {
        let response = TokenResponse {
            token_type: TokenType::DPoP,
            issued_token_type: None,
            access_token: "at".into(),
            expires_in: Some(3600),
            refresh_token: None,
            scope: Some("openid".to_owned()),
            id_token: None,
        };
        let body = serde_json::to_value(&response).unwrap();
        assert_eq!(
            body,
            json!({
                "token_type": "DPoP",
                "access_token": "at",
                "expires_in": 3600,
                "scope": "openid",
            })
        );
        assert_eq!(
            serde_json::from_value::<TokenResponse>(body).unwrap(),
            response
        );
        let with_id = TokenResponse {
            id_token: Some("id-token-value".into()),
            ..response
        };
        assert!(!format!("{with_id:?}").contains("id-token-value"));
        assert_eq!(
            serde_json::to_value(&with_id).unwrap()["id_token"],
            "id-token-value"
        );
        assert_eq!(
            serde_json::to_value(TokenType::Bearer).unwrap(),
            json!("Bearer")
        );
    }

    #[test]
    fn introspection_keeps_extension_members() {
        let body = json!({
            "active": true,
            "sub": "user-1",
            "aud": ["a", "b"],
            "exp": 1_700_000_000.5,
            "act": { "sub": "agent", "client_id": "agent", "act": { "sub": "user-1", "client_id": "console" } },
            "cnf": { "jkt": "thumbprint" },
            "org_id": "org-1",
        });
        let response: IntrospectionResponse = serde_json::from_value(body.clone()).unwrap();
        assert!(response.active);
        assert_eq!(
            response.aud,
            Some(Audience::Many(vec!["a".into(), "b".into()]))
        );
        assert_eq!(
            response
                .act
                .as_ref()
                .unwrap()
                .act
                .as_ref()
                .unwrap()
                .client_id,
            "console"
        );
        assert_eq!(response.extensions.get("org_id"), Some(&json!("org-1")));
        assert_eq!(serde_json::to_value(&response).unwrap(), body);

        let single: IntrospectionResponse =
            serde_json::from_value(json!({ "active": false, "aud": "a" })).unwrap();
        assert_eq!(single.aud, Some(Audience::One("a".into())));
        assert_eq!(
            serde_json::to_value(IntrospectionResponse::default()).unwrap(),
            json!({ "active": false })
        );
    }
}

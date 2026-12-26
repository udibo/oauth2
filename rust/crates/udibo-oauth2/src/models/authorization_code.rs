use std::time::SystemTime;

use crate::OAuth2Types;
use crate::models::{ActorClaim, AuthenticationContext};
use crate::scope::Scope;
use crate::secret::SecretString;

/// An authorization code, issued after the resource owner grants authorization
/// and exchanged for tokens at the token endpoint.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AuthorizationCode<T: OAuth2Types> {
    /// The code.
    pub code: SecretString,
    /// When the code expires.
    pub expires_at: SystemTime,
    /// The client that requested authorization.
    pub client: T::Client,
    /// The user who authorized the request.
    pub user: T::User,
    /// The scope that was authorized.
    pub scope: Option<Scope>,
    /// The redirect URI of the authorization request.
    pub redirect_uri: Option<String>,
    /// The PKCE code challenge.
    pub challenge: Option<String>,
    /// The PKCE challenge method, `S256` or `plain`.
    pub challenge_method: Option<String>,
    /// The OpenID Connect nonce, echoed into the ID token.
    pub nonce: Option<String>,
    /// The authentication event captured at issuance. Code stores must persist
    /// and restore it.
    pub authentication_context: Option<AuthenticationContext>,
    /// The exact resource URI (RFC 8707) the request named and the resource
    /// policy accepted. A store used with resource indicators must restore it
    /// unchanged: the grant refuses a code whose stored record lost it.
    pub resource: Option<String>,
    /// RFC 9449 section 10 thumbprint. Stores must preserve it through save and lookup.
    pub dpop_jkt: Option<String>,
    /// The RFC 8693 actor acting for [`user`](Self::user), such as a support
    /// person signed in as the user. Code stores must persist it and restore
    /// it unchanged: the grant refuses to issue a code whose stored record
    /// lost it. The access token names it in `act`, and no refresh token is
    /// issued.
    pub actor: Option<ActorClaim>,
}

impl<T: OAuth2Types> AuthorizationCode<T> {
    /// A code issued to `client` for `user`, with every optional field empty.
    pub fn new(
        code: impl Into<SecretString>,
        expires_at: SystemTime,
        client: T::Client,
        user: T::User,
    ) -> Self {
        Self {
            code: code.into(),
            expires_at,
            client,
            user,
            scope: None,
            redirect_uri: None,
            challenge: None,
            challenge_method: None,
            nonce: None,
            authentication_context: None,
            resource: None,
            dpop_jkt: None,
            actor: None,
        }
    }
}

/// The raw parameters of an authorization request (RFC 6749 section 4.1.1),
/// before the authorization endpoint validates them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthorizeParameters {
    /// Raw space-delimited `acr_values`.
    pub acr_values: Option<String>,
    /// Raw `max_age` in seconds.
    pub max_age: Option<String>,
    /// Raw `prompt` values.
    pub prompt: Option<String>,
    /// `response_type`, which must be `code`.
    pub response_type: Option<String>,
    /// `client_id`.
    pub client_id: Option<String>,
    /// `redirect_uri`.
    pub redirect_uri: Option<String>,
    /// `state`, the client's opaque CSRF value.
    pub state: Option<String>,
    /// Space-delimited `scope`.
    pub scope: Option<String>,
    /// The PKCE `code_challenge` (RFC 7636).
    pub challenge: Option<String>,
    /// The PKCE `code_challenge_method`.
    pub challenge_method: Option<String>,
    /// The OpenID Connect `nonce`.
    pub nonce: Option<String>,
}

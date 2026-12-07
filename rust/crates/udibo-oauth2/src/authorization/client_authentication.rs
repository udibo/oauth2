//! Client authentication shared by the authorization server's endpoints and
//! its grants, so every endpoint answers an unauthenticated or wrongly
//! authenticated request the same way (RFC 6749 section 2.3).

use std::borrow::Cow;

use http::header::AUTHORIZATION;
use http::{HeaderMap, HeaderName};

use super::Form;
use crate::OAuth2Types;
use crate::basic_auth::parse_basic_auth;
use crate::error::{ErrorCode, OAuth2Error};
use crate::models::ClientCredentials;
use crate::services::ClientService;

/// How a request carried its client credentials. Says nothing about whether
/// they were checked; [`AuthenticatedClient::method`] says that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CredentialTransport {
    /// HTTP Basic authentication (RFC 6749 section 2.3.1).
    Basic,
    /// `client_id` and `client_secret` in the form body.
    Body,
}

/// The client credentials a request presented, and how it carried them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PresentedCredentials {
    /// The client id and secret.
    pub credentials: ClientCredentials,
    /// How the request carried them.
    pub transport: CredentialTransport,
}

impl PresentedCredentials {
    /// Credentials carried by `transport`.
    pub fn new(credentials: ClientCredentials, transport: CredentialTransport) -> Self {
        Self {
            credentials,
            transport,
        }
    }

    /// The presented secret, unless it is missing or empty. An empty secret,
    /// which a Basic header of `client_id:` decodes to, counts as none.
    pub fn secret(&self) -> Option<&str> {
        self.credentials
            .client_secret
            .as_ref()
            .map(|secret| secret.expose_secret())
            .filter(|secret| !secret.is_empty())
    }
}

/// How the client was authenticated: the check that actually ran, named as
/// RFC 7591's `token_endpoint_auth_method` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ClientAuthMethod {
    /// A secret was verified, presented with HTTP Basic.
    ClientSecretBasic,
    /// A secret was verified, presented in the form body.
    ClientSecretPost,
    /// No secret was verified: a public client identified by `client_id`
    /// alone, or by a PKCE `code_verifier` in place of a secret.
    None,
}

impl ClientAuthMethod {
    /// The RFC 7591 name: `client_secret_basic`, `client_secret_post` or
    /// `none`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
            Self::None => "none",
        }
    }

    /// Whether a secret was verified.
    pub fn verified_secret(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// A client the request authenticated as, and how.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AuthenticatedClient<T: OAuth2Types> {
    /// The client.
    pub client: T::Client,
    /// The check that authenticated it.
    pub method: ClientAuthMethod,
}

impl<T: OAuth2Types> AuthenticatedClient<T> {
    /// A client authenticated by `method`.
    pub fn new(client: T::Client, method: ClientAuthMethod) -> Self {
        Self { client, method }
    }
}

pub(crate) fn header_text(headers: &HeaderMap, name: HeaderName) -> Option<String> {
    let mut values = headers.get_all(name).iter().peekable();
    values.peek()?;
    let text = values
        .map(|value| {
            value
                .as_bytes()
                .iter()
                .map(|&byte| char::from(byte))
                .collect::<String>()
                .trim_matches([' ', '\t'])
                .to_owned()
        })
        .collect::<Vec<_>>()
        .join(", ");
    Some(text)
}

fn uses_basic(authorization: &str) -> bool {
    let segments: Vec<&str> = authorization.split(',').collect();
    let last = segments.len().saturating_sub(1);
    segments.iter().enumerate().any(|(index, segment)| {
        let segment = segment.trim_start_matches([' ', '\t']);
        let Some(scheme) = segment.get(..5) else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("basic") {
            return false;
        }
        match segment.as_bytes().get(5) {
            Some(b' ' | b'\t') => true,
            Some(_) => false,
            None => index == last,
        }
    })
}

fn invalid_request(description: &'static str) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidRequest, description)
}

fn invalid_client(description: &'static str) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidClient, description)
}

/// Reads the credentials a request presents by the one client
/// authentication method it uses: HTTP Basic (RFC 6749 section 2.3.1), or
/// `client_id` and `client_secret` in `form`, the body the endpoint already
/// parsed. A `client_id` alone identifies a public client. An `Authorization`
/// header with a scheme other than Basic is not client authentication and is
/// ignored when the body names a client.
///
/// Header values are read byte for byte as Latin-1, trimmed of spaces and
/// tabs, and repeated `Authorization` headers are joined with `, `, as the
/// Fetch API's `Headers.get` does.
///
/// # Errors
///
/// - [`ErrorCode::InvalidRequest`] when the request uses more than one
///   method (Basic plus a body `client_secret` or a `client_assertion`, or a
///   body `client_secret` plus a `client_assertion`), or sends Basic
///   credentials with a body `client_id` naming another client.
/// - [`ErrorCode::InvalidClient`] when it presents no usable credentials, or
///   its Basic header is malformed.
pub fn extract_client_credentials(
    headers: &HeaderMap,
    form: &Form,
) -> Result<PresentedCredentials, OAuth2Error> {
    let authorization = header_text(headers, AUTHORIZATION).filter(|value| !value.is_empty());
    let basic = authorization.as_deref().is_some_and(uses_basic);
    let client_id = form.get("client_id");
    let client_secret = form.get("client_secret");
    let assertion = form.has("client_assertion") || form.has("client_assertion_type");
    let methods = [basic, client_secret.is_some(), assertion]
        .into_iter()
        .filter(|used| *used)
        .count();
    if methods > 1 {
        return Err(invalid_request("multiple client authentication methods"));
    }

    if basic {
        let credentials = parse_basic_auth(authorization.as_deref())?;
        if client_id.is_some_and(|id| id != credentials.name) {
            return Err(invalid_request(
                "client_id does not match the Basic credentials",
            ));
        }
        return Ok(PresentedCredentials::new(
            client_credentials(credentials.name, Some(credentials.pass)),
            CredentialTransport::Basic,
        ));
    }

    if let Some(client_id) = client_id {
        return Ok(PresentedCredentials::new(
            client_credentials(client_id.to_owned(), client_secret.map(str::to_owned)),
            CredentialTransport::Body,
        ));
    }

    Err(invalid_client(if authorization.is_some() {
        "unsupported authorization header"
    } else {
        "client authentication required"
    }))
}

fn client_credentials(client_id: String, client_secret: Option<String>) -> ClientCredentials {
    ClientCredentials {
        client_id,
        client_secret: client_secret.map(Into::into),
    }
}

/// Authenticates the client `presented` names through `client_service`, and
/// records how: [`ClientAuthMethod::ClientSecretBasic`] or
/// [`ClientSecretPost`](ClientAuthMethod::ClientSecretPost) when a non-empty
/// secret was checked, [`None`](ClientAuthMethod::None) otherwise.
///
/// The secret is passed to [`ClientService::get_authenticated`] as presented,
/// an empty one included, since the service decides what an empty secret
/// means for a public client.
///
/// # Errors
///
/// [`ErrorCode::InvalidClient`] when no client matches the credentials, or
/// when the client service refuses with an [`OAuth2Error`] below 500: the
/// answer never reveals whether a client exists (root `PORTING.md` rule 8).
/// `server_error` when the client service fails any other way.
pub async fn authenticate_client_credentials<T: OAuth2Types>(
    presented: &PresentedCredentials,
    client_service: &(impl ClientService<T> + ?Sized),
) -> Result<AuthenticatedClient<T>, OAuth2Error> {
    let credentials = &presented.credentials;
    if credentials
        .client_secret
        .as_ref()
        .is_some_and(|secret| crate::secret::is_secret_placeholder(secret.expose_secret()))
    {
        return Err(invalid_client("client authentication failed"));
    }
    let secret: Option<Cow<'_, str>> = credentials
        .client_secret
        .as_ref()
        .map(|secret| Cow::Borrowed(secret.expose_secret()));
    let client = fixed_answer(
        client_service
            .get_authenticated(&credentials.client_id, secret.as_deref())
            .await,
    )?
    .flatten()
    .ok_or_else(|| invalid_client("client authentication failed"))?;
    let method = match (presented.secret(), presented.transport) {
        (None, _) => ClientAuthMethod::None,
        (Some(_), CredentialTransport::Basic) => ClientAuthMethod::ClientSecretBasic,
        (Some(_), CredentialTransport::Body) => ClientAuthMethod::ClientSecretPost,
    };
    Ok(AuthenticatedClient::new(client, method))
}

/// Settles application code's failure at an endpoint whose answer the spec
/// fixes (root `PORTING.md` rule 8): client authentication, introspection,
/// revocation, and the client lookup before the authorization endpoint
/// validates the redirect URI. `Ok(None)` when the code refused with an OAuth
/// error below 500, which the caller answers with its fixed answer; any
/// other failure is `server_error`.
pub(crate) fn fixed_answer<V, E: Into<OAuth2Error>>(
    result: Result<V, E>,
) -> Result<Option<V>, OAuth2Error> {
    match result.map_err(Into::into) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.status().as_u16() < 500 => Ok(None),
        Err(error) if error.code() == ErrorCode::Server => Err(error),
        Err(error) => Err(OAuth2Error::unexpected(error)),
    }
}

#[cfg(test)]
mod tests;
